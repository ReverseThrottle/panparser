"""Unit tests for export_ipsec_tunnels() — issue #79 coverage backfill.

Covers tunnel-interface binding, auto-key IKE gateway references, IPsec
crypto profile, proxy-id local/remote/protocol handling, and (issue #164)
the <tunnel-monitor> → SCM ``tunnel_monitor`` mapping plus its
destination-ip-missing migration warning.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_ipsec_tunnels
from export.writer import build_export


def _net(xml_str: str):
    return ET.fromstring(f"<network>{xml_str}</network>")


def _tunnels(inner: str) -> str:
    return f"<tunnel><ipsec>{inner}</ipsec></tunnel>"


def _build_export(xml: str) -> dict:
    return build_export(
        ET.fromstring("<config version='11.1.0'/>"),
        ET.fromstring("<vsys/>"),
        ET.fromstring("<shared/>"),
        _net(xml),
        "ipsec-tunnels.xml",
        "vsys1",
    )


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
        assert notes == []
        assert out == [{"name": "tun-ak", "auto_key": {}}]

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
        out, _ = export_ipsec_tunnels(_net(xml))
        assert out[0]["auto_key"]["ike_gateway"] == [{"name": "gw-named"}]

    def test_proxy_id_name_only(self):
        xml = _tunnels("""
        <entry name="tun-px-min">
          <auto-key>
            <proxy-id><entry name="px-bare"/></proxy-id>
          </auto-key>
        </entry>
        """)
        out, _ = export_ipsec_tunnels(_net(xml))
        assert out[0]["auto_key"]["proxy_id"] == [{"name": "px-bare"}]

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
        out, _ = export_ipsec_tunnels(_net(xml))
        assert out[0]["auto_key"]["proxy_id"] == [{"name": "px-1", "local": "10.0.0.0/8"}]

    def test_tunnel_interface_omitted_when_absent(self):
        xml = _tunnels("""
        <entry name="tun-noiface">
          <auto-key><ipsec-crypto-profile>default</ipsec-crypto-profile></auto-key>
        </entry>
        """)
        out, _ = export_ipsec_tunnels(_net(xml))
        assert "tunnel_interface" not in out[0]
        assert out[0]["auto_key"] == {"ipsec_crypto_profile": "default"}

    def test_multiple_tunnels_preserve_order(self):
        xml = _tunnels("""
        <entry name="tun-z"/>
        <entry name="tun-a"/>
        """)
        out, _ = export_ipsec_tunnels(_net(xml))
        assert [t["name"] for t in out] == ["tun-z", "tun-a"]


class TestExportIpsecTunnelMonitor:
    """Issue #164: <tunnel-monitor> → SCM tunnel_monitor."""

    def test_enabled_monitor_with_destination_ip_and_proxy_id(self):
        xml = _tunnels("""
        <entry name="tun-mon">
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.1</destination-ip>
            <proxy-id>px-monitor</proxy-id>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-mon",
            "tunnel_monitor": {
                "enable": True,
                "destination_ip": "10.9.9.1",
                "proxy_id": "px-monitor",
            },
        }]

    def test_disabled_monitor_emits_enable_false(self):
        xml = _tunnels("""
        <entry name="tun-mon-off">
          <tunnel-monitor>
            <enable>no</enable>
            <destination-ip>10.9.9.2</destination-ip>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-mon-off",
            "tunnel_monitor": {"enable": False, "destination_ip": "10.9.9.2"},
        }]

    def test_missing_enable_defaults_true(self):
        xml = _tunnels("""
        <entry name="tun-mon-default">
          <tunnel-monitor>
            <destination-ip>10.9.9.3</destination-ip>
          </tunnel-monitor>
        </entry>
        <entry name="tun-mon-empty-enable">
          <tunnel-monitor>
            <enable/>
            <destination-ip>10.9.9.5</destination-ip>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert [t["tunnel_monitor"] for t in out] == [
            {"enable": True, "destination_ip": "10.9.9.3"},
            {"enable": True, "destination_ip": "10.9.9.5"},
        ]

    def test_empty_proxy_id_omitted(self):
        xml = _tunnels("""
        <entry name="tun-mon-empty-px">
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.4</destination-ip>
            <proxy-id/>
          </tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out[0]["tunnel_monitor"] == {
            "enable": True,
            "destination_ip": "10.9.9.4",
        }

    def test_monitor_missing_destination_ip_warns_and_omits_key(self):
        xml = _tunnels("""
        <entry name="tun-mon-nodest">
          <tunnel-monitor><enable>yes</enable></tunnel-monitor>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert out == [{"name": "tun-mon-nodest"}]
        assert len(notes) == 1
        assert notes[0]["severity"] == "warn"
        assert notes[0]["object_path"] == "network/ipsec_tunnels/tun-mon-nodest"
        assert "tun-mon-nodest" in notes[0]["message"]
        assert "destination-ip" in notes[0]["message"]

    def test_no_monitor_keeps_current_output_shape(self):
        xml = _tunnels("""
        <entry name="tun-plain">
          <tunnel-interface>tunnel.3</tunnel-interface>
          <auto-key><ipsec-crypto-profile>default</ipsec-crypto-profile></auto-key>
        </entry>
        """)
        out, notes = export_ipsec_tunnels(_net(xml))
        assert notes == []
        assert out == [{
            "name": "tun-plain",
            "tunnel_interface": "tunnel.3",
            "auto_key": {"ipsec_crypto_profile": "default"},
        }]


class TestExportIpsecTunnelMonitorSdkContract:
    """Pin the emitted shape to pan-scm-sdk 0.14.0's TunnelMonitor model."""

    def test_emitted_monitor_validates_against_sdk_model(self):
        import pytest

        pytest.importorskip("scm")
        from scm.models.network.ipsec_tunnel import TunnelMonitor

        xml = _tunnels("""
        <entry name="tun-mon">
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.1</destination-ip>
            <proxy-id>px-monitor</proxy-id>
          </tunnel-monitor>
        </entry>
        """)
        out, _ = export_ipsec_tunnels(_net(xml))
        TunnelMonitor(**out[0]["tunnel_monitor"])

    def test_sdk_model_rejects_monitor_without_destination_ip(self):
        import pytest

        pytest.importorskip("scm")
        from pydantic import ValidationError
        from scm.models.network.ipsec_tunnel import TunnelMonitor

        with pytest.raises(ValidationError):
            TunnelMonitor(enable=True)


class TestBuildExportIpsecTunnelMonitor:
    """Issue #164: writer surfaces tunnel-monitor notes in migration_warnings."""

    def test_build_export_emits_tunnel_monitor_payload(self):
        data = _build_export(_tunnels("""
        <entry name="tun-mon">
          <tunnel-monitor>
            <enable>yes</enable>
            <destination-ip>10.9.9.1</destination-ip>
          </tunnel-monitor>
        </entry>
        """))
        assert data["network"]["ipsec_tunnels"] == [{
            "name": "tun-mon",
            "tunnel_monitor": {"enable": True, "destination_ip": "10.9.9.1"},
        }]
        assert not [
            w for w in data["migration_warnings"]
            if w["object_path"].startswith("network/ipsec_tunnels/")
        ]

    def test_build_export_surfaces_destination_ip_missing_warning(self):
        data = _build_export(_tunnels("""
        <entry name="ipsec-vpn-1">
          <tunnel-monitor><enable>yes</enable></tunnel-monitor>
        </entry>
        """))
        assert data["network"]["ipsec_tunnels"] == [{"name": "ipsec-vpn-1"}]
        warns = [
            w for w in data["migration_warnings"]
            if w["object_path"] == "network/ipsec_tunnels/ipsec-vpn-1"
        ]
        assert len(warns) == 1
        assert warns[0]["severity"] == "warn"
        assert "ipsec-vpn-1" in warns[0]["message"]
        assert "destination-ip" in warns[0]["message"]
