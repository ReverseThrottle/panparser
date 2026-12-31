"""Unit tests for export_ipsec_tunnels() — issue #79 coverage backfill.

Covers tunnel-interface binding, auto-key IKE gateway references, IPsec
crypto profile, proxy-id local/remote/protocol handling, anti-replay/copy-TOS,
and tunnel-monitor export/migration warnings.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_ipsec_tunnels
from export.writer import build_export


def _net(xml_str: str):
    return ET.fromstring(f"<network>{xml_str}</network>")


def _tunnels(inner: str) -> str:
    return f"<tunnel><ipsec>{inner}</ipsec></tunnel>"


class TestExportIpsecTunnels:
    def test_returns_empty_when_network_root_none(self):
        assert export_ipsec_tunnels(None) == ([], [])

    def test_returns_empty_when_no_ipsec_container(self):
        assert export_ipsec_tunnels(_net("<tunnel><ssl/></tunnel>")) == ([], [])

    def test_returns_empty_when_no_entries(self):
        assert export_ipsec_tunnels(_net(_tunnels(""))) == ([], [])

    def test_full_tunnel_with_proxy_ids(self):
        xml = _tunnels("""
        <entry name="tun-partner">
          <tunnel-interface>tunnel.10</tunnel-interface>
          <auto-key>
            <ike-gateway>
              <entry name="gw-partner"/>
              <entry name="gw-backup"/>
            </ike-gateway>
            <ipsec-crypto-profile>strong-ipsec</ipsec-crypto-profile>
            <proxy-id>
              <entry name="net-a">
                <local>10.1.0.0/16</local>
                <remote>10.2.0.0/16</remote>
                <protocol><tcp/></protocol>
              </entry>
              <entry name="net-b">
                <local>10.3.0.0/16</local>
                <remote>10.4.0.0/16</remote>
                <protocol><udp/></protocol>
              </entry>
              <entry name="net-any">
                <local>10.5.0.0/16</local>
                <remote>10.6.0.0/16</remote>
                <protocol><any/></protocol>
              </entry>
            </proxy-id>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-partner",
            "tunnel_interface": "tunnel.10",
            "auto_key": {
                "ike_gateway": [{"name": "gw-partner"}, {"name": "gw-backup"}],
                "ipsec_crypto_profile": "strong-ipsec",
                "proxy_id": [
                    {"name": "net-a", "local": "10.1.0.0/16", "remote": "10.2.0.0/16",
                     "protocol": {"tcp": {}}},
                    {"name": "net-b", "local": "10.3.0.0/16", "remote": "10.4.0.0/16",
                     "protocol": {"udp": {}}},
                    # <any/> → protocol omitted (SCM default = any)
                    {"name": "net-any", "local": "10.5.0.0/16", "remote": "10.6.0.0/16"},
                ],
            },
        }]

    def test_minimal_tunnel_name_only(self):
        xml = _tunnels('<entry name="tun-bare"/>')
        assert export_ipsec_tunnels(_net(xml)) == ([{"name": "tun-bare"}], [])

    def test_empty_auto_key_yields_empty_dict(self):
        xml = _tunnels('<entry name="tun-ak"><auto-key/></entry>')
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out == [{"name": "tun-ak", "auto_key": {}}]
        assert notes == []

    def test_unnamed_ike_gateway_entries_filtered(self):
        xml = _tunnels("""
        <entry name="tun-gw-filter">
          <auto-key>
            <ike-gateway>
              <entry name="gw-named"/>
              <entry/>
            </ike-gateway>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["auto_key"]["ike_gateway"] == [{"name": "gw-named"}]
        assert notes == []

    def test_proxy_id_name_only(self):
        xml = _tunnels("""
        <entry name="tun-px-min">
          <auto-key>
            <proxy-id><entry name="px-bare"/></proxy-id>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["auto_key"]["proxy_id"] == [{"name": "px-bare"}]
        assert notes == []

    def test_proxy_id_without_protocol_element(self):
        xml = _tunnels("""
        <entry name="tun-px-noproto">
          <auto-key>
            <proxy-id>
              <entry name="px-1"><local>10.0.0.0/8</local></entry>
            </proxy-id>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["auto_key"]["proxy_id"] == [{"name": "px-1", "local": "10.0.0.0/8"}]
        assert notes == []

    def test_tunnel_interface_omitted_when_absent(self):
        xml = _tunnels("""
        <entry name="tun-noiface">
          <auto-key><ipsec-crypto-profile>default</ipsec-crypto-profile></auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert "tunnel_interface" not in out[0]
        assert out[0]["auto_key"] == {"ipsec_crypto_profile": "default"}
        assert notes == []

    def test_multiple_tunnels_preserve_order(self):
        xml = _tunnels("""
        <entry name="tun-z"/>
        <entry name="tun-a"/>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert [t["name"] for t in out] == ["tun-z", "tun-a"]
        assert notes == []

    def test_anti_replay_yes(self):
        xml = _tunnels("""
        <entry name="tun-ar-yes">
          <tunnel-interface>tunnel.5</tunnel-interface>
          <anti-replay>yes</anti-replay>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["anti_replay"] is True
        assert "copy_tos" not in out[0]
        assert notes == []

    def test_anti_replay_no(self):
        xml = _tunnels("""
        <entry name="tun-ar-no">
          <tunnel-interface>tunnel.11</tunnel-interface>
          <anti-replay>no</anti-replay>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["anti_replay"] is False
        assert "copy_tos" not in out[0]
        assert notes == []

    def test_copy_tos_no(self):
        xml = _tunnels("""
        <entry name="tun-tos-no">
          <tunnel-interface>tunnel.20</tunnel-interface>
          <copy-tos>no</copy-tos>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["copy_tos"] is False
        assert "anti_replay" not in out[0]
        assert notes == []

    def test_copy_tos_yes(self):
        xml = _tunnels("""
        <entry name="tun-tos-yes">
          <tunnel-interface>tunnel.21</tunnel-interface>
          <copy-tos>yes</copy-tos>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["copy_tos"] is True
        assert "anti_replay" not in out[0]
        assert notes == []

    def test_anti_replay_and_copy_tos_absent(self):
        xml = _tunnels("""
        <entry name="tun-defaults">
          <tunnel-interface>tunnel.1</tunnel-interface>
          <auto-key>
            <ike-gateway><entry name="gw-1"/></ike-gateway>
            <ipsec-crypto-profile>default</ipsec-crypto-profile>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert "anti_replay" not in out[0]
        assert "copy_tos" not in out[0]
        assert notes == []

    def test_anti_replay_and_copy_tos_both_present(self):
        xml = _tunnels("""
        <entry name="TOK-VPN">
          <tunnel-interface>tunnel.20</tunnel-interface>
          <anti-replay>yes</anti-replay>
          <copy-tos>no</copy-tos>
          <auto-key>
            <ike-gateway><entry name="TOK-IKE-GW"/></ike-gateway>
            <ipsec-crypto-profile>default</ipsec-crypto-profile>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out[0]["anti_replay"] is True
        assert out[0]["copy_tos"] is False
        assert notes == []

    def test_contract_with_scm_sdk(self):
        import pytest

        pytest.importorskip("scm")
        from scm.models.network.ipsec_tunnel import IPsecTunnelCreateModel

        xml = _tunnels("""
        <entry name="TOK-VPN">
          <tunnel-interface>tunnel.20</tunnel-interface>
          <anti-replay>yes</anti-replay>
          <copy-tos>no</copy-tos>
          <auto-key>
            <ike-gateway><entry name="TOK-IKE-GW"/></ike-gateway>
            <ipsec-crypto-profile>default</ipsec-crypto-profile>
          </auto-key>
        </entry>
        <entry name="tun-ar-off-tos-on">
          <tunnel-interface>tunnel.21</tunnel-interface>
          <anti-replay>no</anti-replay>
          <copy-tos>yes</copy-tos>
          <auto-key>
            <ike-gateway><entry name="gw-2"/></ike-gateway>
            <ipsec-crypto-profile>default</ipsec-crypto-profile>
          </auto-key>
        </entry>
        <entry name="tun-defaults">
          <tunnel-interface>tunnel.22</tunnel-interface>
          <auto-key>
            <ike-gateway><entry name="gw-3"/></ike-gateway>
            <ipsec-crypto-profile>default</ipsec-crypto-profile>
          </auto-key>
        </entry>
        """)
        exported, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        models = {}
        for t in exported:
            # pan-scm-sdk 0.14.0 IPsecTunnelCreateModel (extra="forbid") omits
            # tunnel_interface; pan_migration reshapes it and sends raw POST.
            payload = {k: v for k, v in t.items() if k != "tunnel_interface"}
            models[t["name"]] = IPsecTunnelCreateModel(folder="vsys1", **payload)

        assert models["TOK-VPN"].anti_replay is True
        assert models["TOK-VPN"].copy_tos is False
        assert models["tun-ar-off-tos-on"].anti_replay is False
        assert models["tun-ar-off-tos-on"].copy_tos is True
        assert models["tun-defaults"].anti_replay is None
        assert models["tun-defaults"].copy_tos is False

    def test_tunnel_monitor_enabled_with_destination_ip_and_proxy_id(self):
        xml = _tunnels("""
        <entry name="tun-mon-full">
          <tunnel-interface>tunnel.5</tunnel-interface>
          <auto-key>
            <ike-gateway><entry name="gw"/></ike-gateway>
            <ipsec-crypto-profile>cp</ipsec-crypto-profile>
          </auto-key>
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.9</destination-ip>
            <proxy-id>px-1</proxy-id>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-mon-full",
            "tunnel_interface": "tunnel.5",
            "auto_key": {
                "ike_gateway": [{"name": "gw"}],
                "ipsec_crypto_profile": "cp",
            },
            "tunnel_monitor": {
                "enable": True,
                "destination_ip": "10.9.9.9",
                "proxy_id": "px-1",
            },
        }]

    def test_tunnel_monitor_enabled_without_proxy_id(self):
        xml = _tunnels("""
        <entry name="tun-mon-basic">
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.9</destination-ip>
            <proxy-id/>
          </tunnel-monitor>
        </entry>
        <entry name="tun-mon-ws-proxy">
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.9</destination-ip>
            <proxy-id>   </proxy-id>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [
            {
                "name": "tun-mon-basic",
                "tunnel_monitor": {
                    "enable": True,
                    "destination_ip": "10.9.9.9",
                },
            },
            {
                "name": "tun-mon-ws-proxy",
                "tunnel_monitor": {
                    "enable": True,
                    "destination_ip": "10.9.9.9",
                },
            },
        ]

    def test_tunnel_monitor_missing_enable_defaults_to_true(self):
        xml = _tunnels("""
        <entry name="tun-mon-default-enable">
          <tunnel-monitor>
            <destination-ip>10.9.9.10</destination-ip>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-mon-default-enable",
            "tunnel_monitor": {
                "enable": True,
                "destination_ip": "10.9.9.10",
            },
        }]

    def test_tunnel_monitor_disabled_with_destination_ip(self):
        xml = _tunnels("""
        <entry name="tun-mon-disabled">
          <tunnel-monitor>
            <enable>no</enable>
            <destination-ip>10.9.9.11</destination-ip>
          </tunnel-monitor>
        </entry>
        <entry name="tun-mon-disabled-upper">
          <tunnel-monitor>
            <enable> NO </enable>
            <destination-ip>10.9.9.13</destination-ip>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [
            {
                "name": "tun-mon-disabled",
                "tunnel_monitor": {
                    "enable": False,
                    "destination_ip": "10.9.9.11",
                },
            },
            {
                "name": "tun-mon-disabled-upper",
                "tunnel_monitor": {
                    "enable": False,
                    "destination_ip": "10.9.9.13",
                },
            },
        ]

    def test_tunnel_monitor_missing_destination_ip_omits_key_and_warns(self):
        xml = _tunnels("""
        <entry name="tun-mon-nodest">
          <tunnel-interface>tunnel.1</tunnel-interface>
          <tunnel-monitor>
            <enable>yes</enable>
          </tunnel-monitor>
        </entry>
        <entry name="tun-mon-emptydest">
          <tunnel-monitor>
            <enable>no</enable>
            <destination-ip>   </destination-ip>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out == [
            {"name": "tun-mon-nodest", "tunnel_interface": "tunnel.1"},
            {"name": "tun-mon-emptydest"},
        ]
        assert len(notes) == 2
        assert "tun-mon-nodest" in notes[0]
        assert "destination-ip" in notes[0] or "destination_ip" in notes[0]
        assert "tun-mon-emptydest" in notes[1]

    def test_no_tunnel_monitor_keeps_exact_shape_and_no_notes(self):
        xml = _tunnels("""
        <entry name="tun-plain">
          <tunnel-interface>tunnel.2</tunnel-interface>
          <auto-key>
            <ike-gateway><entry name="gw-1"/></ike-gateway>
          </auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-plain",
            "tunnel_interface": "tunnel.2",
            "auto_key": {"ike_gateway": [{"name": "gw-1"}]},
        }]
        assert "tunnel_monitor" not in out[0]

    def test_tunnel_monitor_contract_with_scm_sdk(self):
        import pytest

        pytest.importorskip("scm")
        from scm.models.network.ipsec_tunnel import IPsecTunnelCreateModel

        xml = _tunnels("""
        <entry name="tun-mon-sdk">
          <auto-key>
            <ike-gateway><entry name="gw-sdk"/></ike-gateway>
            <ipsec-crypto-profile>cp-sdk</ipsec-crypto-profile>
            <proxy-id>
              <entry name="px-sdk">
                <local>10.1.0.0/16</local>
                <remote>10.2.0.0/16</remote>
              </entry>
            </proxy-id>
          </auto-key>
          <tunnel-monitor>
            <enable>no</enable>
            <destination-ip>10.9.9.12</destination-ip>
            <proxy-id>px-sdk</proxy-id>
          </tunnel-monitor>
        </entry>
        <entry name="tun-mon-min">
          <auto-key>
            <ike-gateway><entry name="gw-sdk"/></ike-gateway>
            <ipsec-crypto-profile>cp-sdk</ipsec-crypto-profile>
          </auto-key>
          <tunnel-monitor>
            <destination-ip>10.9.9.14</destination-ip>
            <proxy-id>   </proxy-id>
          </tunnel-monitor>
        </entry>
        <entry name="tun-mon-nodest">
          <auto-key>
            <ike-gateway><entry name="gw-sdk"/></ike-gateway>
            <ipsec-crypto-profile>cp-sdk</ipsec-crypto-profile>
          </auto-key>
          <tunnel-monitor>
            <enable>yes</enable>
          </tunnel-monitor>
        </entry>
        """)
        exported, notes = export_ipsec_tunnels(_net(xml))
        assert len(notes) == 1
        assert "tun-mon-nodest" in notes[0]
        models = {}
        for t in exported:
            payload = {
                k: v for k, v in t.items() if k != "tunnel_interface"
            }
            models[t["name"]] = IPsecTunnelCreateModel(folder="vsys1", **payload)

        assert models["tun-mon-sdk"].tunnel_monitor.enable is False
        assert models["tun-mon-sdk"].tunnel_monitor.destination_ip == "10.9.9.12"
        assert models["tun-mon-sdk"].tunnel_monitor.proxy_id == "px-sdk"
        assert models["tun-mon-min"].tunnel_monitor.enable is True
        assert models["tun-mon-min"].tunnel_monitor.destination_ip == "10.9.9.14"
        assert models["tun-mon-min"].tunnel_monitor.proxy_id is None
        assert models["tun-mon-nodest"].tunnel_monitor is None


class TestBuildExportIpsecTunnelMonitorWiring:
    def test_build_export_emits_tunnel_monitor_and_surfaces_missing_dest_warning(self):
        root = ET.fromstring("<config version='11.1.0'/>")
        vsys = ET.fromstring("<vsys/>")
        net = _net(_tunnels("""
        <entry name="tun-good">
          <tunnel-interface>tunnel.1</tunnel-interface>
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.9</destination-ip>
          </tunnel-monitor>
        </entry>
        <entry name="tun-nodest">
          <tunnel-interface>tunnel.2</tunnel-interface>
          <tunnel-monitor>
            <enable>yes</enable>
          </tunnel-monitor>
        </entry>
        """))
        data = build_export(root, vsys, None, net, "test.xml", "vsys1")
        tunnels = {t["name"]: t for t in data["network"]["ipsec_tunnels"]}
        assert tunnels["tun-good"]["tunnel_monitor"] == {
            "enable": True,
            "destination_ip": "10.9.9.9",
        }
        assert "tunnel_monitor" not in tunnels["tun-nodest"]

        tunnel_warnings = [
            w for w in data["migration_warnings"]
            if w["object_path"] == "network/ipsec_tunnels"
        ]
        assert len(tunnel_warnings) == 1
        assert tunnel_warnings[0]["severity"] == "warn"
        assert "tun-nodest" in tunnel_warnings[0]["message"]
