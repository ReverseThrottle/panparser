"""Regression tests for malformed numeric XML leaves during SCM export.

Guards every XML-to-int conversion in export/objects.py so non-integer leaf
text (e.g. 'abc', '12.5', Unicode superscript '²') is skipped and reported via
migration_warnings instead of aborting build_export() / the CLI with an
uncaught ValueError.
"""
from __future__ import annotations

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from export.objects import (
    export_aggregate_interfaces,
    export_ethernet_interfaces,
    export_ike_crypto_profiles,
    export_ipsec_crypto_profiles,
    export_layer2_subinterfaces,
    export_loopback_interfaces,
    export_monitor_profiles,
    export_nat_rules,
    export_vlan_interfaces,
)
from export.writer import build_export
from export_fixtures import network_root, vsys_root

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestMalformedNumericLeavesUnit:
    """Direct exporter unit tests for previously unguarded int() sites."""

    def test_nat_translated_port_malformed_omits_port_and_keeps_address(self):
        vsys = vsys_root("""
        <rulebase><nat><rules>
          <entry name="dnat-bad-port">
            <destination-translation>
              <translated-address>10.1.2.3</translated-address>
              <translated-port>abc</translated-port>
            </destination-translation>
          </entry>
          <entry name="dnat-bad-port-only">
            <destination-translation>
              <translated-port>not-a-port</translated-port>
            </destination-translation>
          </entry>
          <entry name="dnat-good-port">
            <destination-translation>
              <translated-address>10.1.2.4</translated-address>
              <translated-port>8080</translated-port>
            </destination-translation>
          </entry>
        </rules></nat></rulebase>
        """)
        rules = {r["name"]: r for r in export_nat_rules(vsys)}
        assert rules["dnat-bad-port"]["destination_translation"] == {
            "translated_address": "10.1.2.3",
        }
        assert "translated_port" not in rules["dnat-bad-port"]["destination_translation"]
        assert "destination_translation" not in rules["dnat-bad-port-only"]
        assert rules["dnat-good-port"]["destination_translation"] == {
            "translated_address": "10.1.2.4",
            "translated_port": 8080,
        }

    def test_ike_crypto_lifetime_malformed_skipped_and_valid_preserved(self):
        net = network_root("""
        <ike><crypto-profiles><ike-crypto-profiles>
          <entry name="ike-bad">
            <lifetime><seconds>abc</seconds></lifetime>
          </entry>
          <entry name="ike-good">
            <lifetime><seconds>86400</seconds></lifetime>
          </entry>
          <entry name="ike-padded">
            <lifetime><hours> 8 </hours></lifetime>
          </entry>
        </ike-crypto-profiles></crypto-profiles></ike>
        """)
        profiles = {p["name"]: p for p in export_ike_crypto_profiles(net)}
        assert "lifetime" not in profiles["ike-bad"]
        assert profiles["ike-good"]["lifetime"] == {"seconds": 86400}
        assert profiles["ike-padded"]["lifetime"] == {"hours": 8}

    def test_ipsec_crypto_lifetime_malformed_skipped_and_valid_preserved(self):
        net = network_root("""
        <ike><crypto-profiles><ipsec-crypto-profiles>
          <entry name="ipsec-bad">
            <lifetime><seconds>thirty</seconds></lifetime>
            <lifesize><gb>lots</gb></lifesize>
          </entry>
          <entry name="ipsec-good">
            <lifetime><seconds>86400</seconds></lifetime>
            <lifesize><gb>10</gb></lifesize>
          </entry>
          <entry name="ipsec-whitespace">
            <lifetime><seconds>   </seconds></lifetime>
            <lifesize><mb>
            </mb></lifesize>
          </entry>
        </ipsec-crypto-profiles></crypto-profiles></ike>
        """)
        profiles = {p["name"]: p for p in export_ipsec_crypto_profiles(net)}
        assert "lifetime" not in profiles["ipsec-bad"]
        assert "lifesize" not in profiles["ipsec-bad"]
        assert profiles["ipsec-good"]["lifetime"] == {"seconds": 86400}
        assert profiles["ipsec-good"]["lifesize"] == {"gb": 10}
        assert "lifetime" not in profiles["ipsec-whitespace"]
        assert "lifesize" not in profiles["ipsec-whitespace"]

    def test_monitor_profile_malformed_interval_and_threshold_skipped(self):
        net = network_root("""
        <profiles><monitor-profile>
          <entry name="mon-bad">
            <interval>fast</interval>
            <threshold>high</threshold>
            <action>fail-over</action>
          </entry>
          <entry name="mon-good">
            <interval>3</interval>
            <threshold>5</threshold>
          </entry>
        </monitor-profile></profiles>
        """)
        profiles = {p["name"]: p for p in export_monitor_profiles(net)}
        assert profiles["mon-bad"] == {"name": "mon-bad", "action": "fail-over"}
        assert profiles["mon-good"] == {"name": "mon-good", "interval": 3, "threshold": 5}

    def test_loopback_and_vlan_mtu_malformed_skipped(self):
        net = network_root("""
        <interface>
          <loopback><units>
            <entry name="loopback.1">
              <mtu>jumbo</mtu>
              <ip><entry name="10.0.0.1/32"/></ip>
            </entry>
          </units></loopback>
          <vlan><units>
            <entry name="vlan.10">
              <mtu>1500px</mtu>
              <ip><entry name="10.0.10.1/24"/></ip>
            </entry>
          </units></vlan>
        </interface>
        """)
        loopbacks, _ = export_loopback_interfaces(net)
        vlans, _ = export_vlan_interfaces(net)
        assert loopbacks == [{"name": "loopback.1", "ip": [{"name": "10.0.0.1/32"}]}]
        assert vlans == [{"name": "vlan.10", "ip": [{"name": "10.0.10.1/24"}]}]

    def test_ethernet_subinterface_mtu_tag_dhcp_and_pppoe_malformed_skipped(self):
        net = network_root("""
        <interface><ethernet>
          <entry name="ethernet1/1">
            <layer3>
              <dhcp-client>
                <create-default-route>yes</create-default-route>
                <default-route-metric>bad</default-route-metric>
              </dhcp-client>
              <pppoe>
                <enable>yes</enable>
                <default-route-metric>\u00b2</default-route-metric>
              </pppoe>
              <units>
                <entry name="ethernet1/1.10">
                  <tag>vlan10</tag>
                  <mtu>bad-mtu</mtu>
                  <ip><entry name="10.10.10.1/24"/></ip>
                </entry>
              </units>
            </layer3>
          </entry>
          <entry name="ethernet1/2">
            <layer2>
              <units>
                <entry name="ethernet1/2.20">
                  <tag>bad-tag</tag>
                </entry>
              </units>
            </layer2>
          </entry>
        </ethernet></interface>
        """)
        parents, subs, _ = export_ethernet_interfaces(net)
        l2_subs = export_layer2_subinterfaces(net, "ethernet")

        eth1 = next(p for p in parents if p["name"] == "ethernet1/1")
        assert eth1["layer3"]["dhcp_client"] == {"create_default_route": True}
        assert "default_route_metric" not in eth1["layer3"]["dhcp_client"]
        assert eth1["pppoe"] == {"enable": True}
        assert "default_route_metric" not in eth1["pppoe"]

        assert subs == [{
            "name": "ethernet1/1.10",
            "parent_interface": "ethernet1/1",
            "ip": [{"name": "10.10.10.1/24"}],
        }]
        assert l2_subs == [{
            "name": "ethernet1/2.20",
            "parent_interface": "ethernet1/2",
        }]

    def test_aggregate_subinterface_mtu_tag_and_dhcp_malformed_skipped(self):
        net = network_root("""
        <interface><aggregate-ethernet>
          <entry name="ae1">
            <layer3>
              <dhcp-client>
                <create-default-route>no</create-default-route>
                <default-route-metric>nan</default-route-metric>
              </dhcp-client>
              <units>
                <entry name="ae1.100">
                  <tag>hundred</tag>
                  <mtu>big</mtu>
                  <ip><entry name="10.100.0.1/24"/></ip>
                </entry>
              </units>
            </layer3>
          </entry>
          <entry name="ae2">
            <layer2>
              <units>
                <entry name="ae2.200">
                  <tag>two-hundred</tag>
                </entry>
              </units>
            </layer2>
          </entry>
        </aggregate-ethernet></interface>
        """)
        parents, subs, _ = export_aggregate_interfaces(net)
        l2_subs = export_layer2_subinterfaces(net, "aggregate-ethernet")

        ae1 = next(p for p in parents if p["name"] == "ae1")
        assert ae1["layer3"]["dhcp_client"] == {"create_default_route": False}
        assert subs == [{
            "name": "ae1.100",
            "parent_interface": "ae1",
            "ip": [{"name": "10.100.0.1/24"}],
        }]
        assert l2_subs == [{
            "name": "ae2.200",
            "parent_interface": "ae2",
        }]


class TestMalformedNumericLeavesBuildExportAndCli:
    """End-to-end build_export() and CLI coverage for malformed numeric text."""

    CONFIG_XML = """\
<config version="10.2.0">
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <ike><crypto-profiles>
          <ike-crypto-profiles>
            <entry name="ike-bad"><lifetime><seconds>abc</seconds></lifetime></entry>
            <entry name="ike-ok"><lifetime><seconds>86400</seconds></lifetime></entry>
          </ike-crypto-profiles>
          <ipsec-crypto-profiles>
            <entry name="ipsec-bad">
              <lifetime><seconds>nope</seconds></lifetime>
              <lifesize><gb>huge</gb></lifesize>
            </entry>
          </ipsec-crypto-profiles>
        </crypto-profiles></ike>
        <profiles>
          <monitor-profile>
            <entry name="mon-bad">
              <interval>x</interval>
              <threshold>y</threshold>
              <action>wait-recover</action>
            </entry>
          </monitor-profile>
          <zone-protection-profile>
            <entry name="zpp-bad">
              <flood>
                <tcp-syn>
                  <enable>yes</enable>
                  <red><alarm-rate>bad-rate</alarm-rate></red>
                </tcp-syn>
              </flood>
              <scan>
                <entry name="8001">
                  <action><block-ip><track-by>source</track-by><duration>forever</duration></block-ip></action>
                  <interval>slow</interval>
                  <threshold>many</threshold>
                </entry>
              </scan>
            </entry>
          </zone-protection-profile>
        </profiles>
        <interface>
          <loopback><units>
            <entry name="loopback.1"><mtu>bad</mtu></entry>
            <entry name="loopback.2"><mtu>   </mtu></entry>
          </units></loopback>
          <vlan><units><entry name="vlan.1"><mtu>bad</mtu></entry></units></vlan>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3>
                <dhcp-client><default-route-metric>bad</default-route-metric></dhcp-client>
                <units><entry name="ethernet1/1.10"><tag>bad</tag><mtu>bad</mtu></entry></units>
              </layer3>
            </entry>
          </ethernet>
          <aggregate-ethernet>
            <entry name="ae1">
              <layer3>
                <units><entry name="ae1.10"><tag>bad</tag><mtu>bad</mtu></entry></units>
              </layer3>
            </entry>
          </aggregate-ethernet>
        </interface>
      </network>
      <vsys>
        <entry name="vsys1">
          <address>
            <entry name="web-1"><ip-netmask>10.0.0.10/32</ip-netmask></entry>
          </address>
          <application>
            <entry name="app-bad-risk">
              <risk>critical</risk>
            </entry>
          </application>
          <log-settings><syslog>
            <entry name="syslog-bad-port">
              <server>
                <entry name="srv1"><server>10.0.0.50</server><port>udp514</port></entry>
              </server>
            </entry>
          </syslog></log-settings>
          <profiles><dos-protection>
            <entry name="dos-bad">
              <resource><sessions><max-concurrent-limit>unlimited</max-concurrent-limit></sessions></resource>
            </entry>
          </dos-protection></profiles>
          <rulebase>
            <nat><rules>
              <entry name="nat-bad-port">
                <destination-translation>
                  <translated-address>10.0.0.10</translated-address>
                  <translated-port>abc</translated-port>
                </destination-translation>
              </entry>
            </rules></nat>
            <dos><rules>
              <entry name="dos-rule-bad">
                <protection>
                  <classified><alarm-rate>ten</alarm-rate></classified>
                </protection>
              </entry>
            </rules></dos>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""

    def test_build_export_succeeds_skips_malformed_and_reports_warnings(self):
        root = ET.fromstring(self.CONFIG_XML)
        vsys = root.find("devices/entry/vsys/entry")
        net = root.find("devices/entry/network")
        data = build_export(root, vsys, None, net, "malformed.xml", "vsys1")

        # Valid sections and values are preserved
        assert data["objects"]["addresses"] == [{"name": "web-1", "ip_netmask": "10.0.0.10/32"}]
        ike_by_name = {p["name"]: p for p in data["network"]["ike_crypto_profiles"]}
        assert ike_by_name["ike-ok"]["lifetime"] == {"seconds": 86400}
        assert "lifetime" not in ike_by_name["ike-bad"]

        nat_rule = data["policy"]["nat_rules"][0]
        assert nat_rule["destination_translation"] == {"translated_address": "10.0.0.10"}
        assert not any(k.startswith("_") for k in nat_rule)

        # Fallback defaults preserved when numeric leaf is malformed
        app = data["objects"]["custom_applications"][0]
        assert app["name"] == "app-bad-risk"
        assert app["risk"] == 1
        syslog = data["objects"]["syslog_server_profiles"][0]
        assert syslog["server"][0]["port"] == 514

        # Whitespace-only numeric leaf omitted without warning
        lb_by_name = {i["name"]: i for i in data["network"]["interfaces"]["loopback"]}
        assert "mtu" not in lb_by_name["loopback.2"]

        # Every malformed leaf emitted a 'warn' migration warning with object_path
        malformed_warnings = [
            w for w in data["migration_warnings"]
            if w["severity"] == "warn" and "Malformed integer" in w["message"]
        ]
        paths = {w["object_path"] for w in malformed_warnings}
        assert "policy/nat_rules/nat-bad-port" in paths
        assert "policy/dos_protection_rules/dos-rule-bad" in paths
        assert "network/ike_crypto_profiles/ike-bad" in paths
        assert "network/ipsec_crypto_profiles/ipsec-bad" in paths
        assert "network/monitor_profiles/mon-bad" in paths
        assert "network/interfaces/loopback/loopback.1" in paths
        assert "network/interfaces/loopback/loopback.2" not in paths
        assert "network/interfaces/vlan/vlan.1" in paths
        assert "network/interfaces/ethernet/ethernet1/1" in paths
        assert "network/interfaces/ethernet_subinterfaces/ethernet1/1.10" in paths
        assert "network/interfaces/aggregate_subinterfaces/ae1.10" in paths
        assert "security_profiles/zone_protection/zpp-bad" in paths
        assert "security_profiles/dos_protection/dos-bad" in paths
        assert "objects/custom_applications/app-bad-risk" in paths
        assert "objects/syslog_server_profiles/syslog-bad-port" in paths
        # Verify lifesize and zone-protection block-ip duration warnings
        assert any(
            w["object_path"] == "network/ipsec_crypto_profiles/ipsec-bad"
            and "lifesize/gb" in w["message"]
            for w in malformed_warnings
        )
        assert any(
            w["object_path"] == "security_profiles/zone_protection/zpp-bad"
            and "block-ip/duration" in w["message"]
            for w in malformed_warnings
        )

    def test_cli_export_succeeds_without_traceback_and_writes_json(self, tmp_path):
        cfg = tmp_path / "malformed.xml"
        out = tmp_path / "export.json"
        cfg.write_text(self.CONFIG_XML, encoding="utf-8")

        proc = subprocess.run(
            [sys.executable, "-m", "panparser", str(cfg), "--output", str(out)],
            cwd=REPO_ROOT,
            capture_output=True,
            timeout=60,
        )
        stderr = proc.stderr.decode()
        assert proc.returncode == 0, stderr
        assert "Traceback" not in stderr
        assert "ValueError" not in stderr
        assert out.exists()

        payload = json.loads(out.read_text(encoding="utf-8"))
        assert payload["policy"]["nat_rules"][0]["destination_translation"] == {
            "translated_address": "10.0.0.10",
        }
        assert any(
            w["severity"] == "warn"
            and w["object_path"] == "policy/nat_rules/nat-bad-port"
            and "abc" in w["message"]
            for w in payload["migration_warnings"]
        )
