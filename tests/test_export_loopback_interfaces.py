"""Field-asserting tests for export_loopback_interfaces() — issue #92 backfill.

Covers numbered units plus bare-parent normalization to the deterministic
next-free 'loopback.N' name (with its migration note), including the
collision case where a 'loopback.1' unit already exists (#140).
"""
from __future__ import annotations

from export.objects import export_loopback_interfaces
from export_fixtures import network_root


def _loopback(inner: str) -> str:
    return f"<interface><loopback>{inner}</loopback></interface>"


class TestExportLoopbackInterfaces:
    def test_none_root(self):
        assert export_loopback_interfaces(None) == ([], [])

    def test_missing_container(self):
        assert export_loopback_interfaces(network_root("<interface><ethernet/></interface>")) == ([], [])

    def test_numbered_units_full_and_minimal(self):
        root = network_root(_loopback("""
        <units>
          <entry name="loopback.10">
            <comment>management loopback</comment>
            <mtu>1500</mtu>
            <interface-management-profile>mgmt-full</interface-management-profile>
            <ip><entry name="10.255.255.1/32"/><entry name="10.255.255.2/32"/><entry/></ip>
          </entry>
          <entry name="loopback.20"/>
        </units>
        """))
        out, notes = export_loopback_interfaces(root)
        assert out == [
            {
                "name": "loopback.10",
                "comment": "management loopback",
                "mtu": 1500,
                "interface_management_profile": "mgmt-full",
                "ip": [{"name": "10.255.255.1/32"}, {"name": "10.255.255.2/32"}],
            },
            {"name": "loopback.20"},
        ]
        assert notes == []

    def test_bare_parent_with_ips_and_mgmt_normalized(self):
        root = network_root(_loopback("""
        <ip><entry name="10.255.255.9/32"/></ip>
        <interface-management-profile>ping-only</interface-management-profile>
        """))
        out, notes = export_loopback_interfaces(root)
        assert out == [{
            "name": "loopback.1",
            "interface_management_profile": "ping-only",
            "ip": [{"name": "10.255.255.9/32"}],
        }]
        assert len(notes) == 1
        assert "normalized to 'loopback.1'" in notes[0]

    def test_bare_parent_mgmt_only(self):
        root = network_root(_loopback("<interface-management-profile>ping-only</interface-management-profile>"))
        out, notes = export_loopback_interfaces(root)
        assert out == [{"name": "loopback.1", "interface_management_profile": "ping-only"}]
        assert len(notes) == 1

    def test_bare_parent_ips_only(self):
        root = network_root(_loopback('<ip><entry name="10.0.0.1/32"/></ip>'))
        out, notes = export_loopback_interfaces(root)
        assert out == [{"name": "loopback.1", "ip": [{"name": "10.0.0.1/32"}]}]
        assert len(notes) == 1

    def test_bare_parent_exported_as_next_free_name_when_unit_loopback_1_exists(self):
        # #140 regression: Loopback0 GRT (bare parent) must survive alongside
        # the numbered loopback.1 unit, with both IPv4 and IPv6, management
        # profile, and comment carried over.
        root = network_root(_loopback("""
        <comment>Loopback0 GRT</comment>
        <interface-management-profile>grt-mgmt</interface-management-profile>
        <ip>
          <entry name="10.0.0.1/32"/>
          <entry name="2001:db8::1/128"/>
        </ip>
        <units>
          <entry name="loopback.1">
            <ip>
              <entry name="10.0.0.2/32"/>
              <entry name="2001:db8::2/128"/>
            </ip>
          </entry>
        </units>
        """))
        out, notes = export_loopback_interfaces(root)
        assert out == [
            {
                "name": "loopback.2",
                "comment": "Loopback0 GRT",
                "interface_management_profile": "grt-mgmt",
                "ip": [
                    {"name": "10.0.0.1/32"},
                    {"name": "2001:db8::1/128"},
                ],
            },
            {
                "name": "loopback.1",
                "ip": [
                    {"name": "10.0.0.2/32"},
                    {"name": "2001:db8::2/128"},
                ],
            },
        ]
        assert len(notes) == 1
        assert "normalized to 'loopback.2'" in notes[0]
        assert "collision with existing 'loopback.1'" in notes[0]

    def test_bare_parent_skips_multiple_occupied_unit_numbers(self):
        root = network_root(_loopback("""
        <ip><entry name="10.0.0.1/32"/></ip>
        <units>
          <entry name="loopback.1"/>
          <entry name="loopback.2"/>
        </units>
        """))
        out, notes = export_loopback_interfaces(root)
        assert [iface["name"] for iface in out] == ["loopback.3", "loopback.1", "loopback.2"]
        assert "normalized to 'loopback.3'" in notes[0]

    def test_bare_parent_without_ips_or_mgmt_ignored(self):
        root = network_root(_loopback("<comment>nothing to carry over</comment>"))
        assert export_loopback_interfaces(root) == ([], [])
