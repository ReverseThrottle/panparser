"""Regression tests for bare parent interfaces colliding with '<bare>.1' (#140).

SCM has no bare loopback/tunnel/vlan variable. When a bare parent carries its
own IPs/management profile AND a '<bare>.1' unit already exists, the parent
must be exported under a deterministic next-free '<bare>.N' name, references
must be rewritten to that name, and the viewer/getter must keep showing the
raw PAN-OS bare name alongside '<bare>.1'.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import (
    export_loopback_interfaces,
    export_tunnel_interfaces,
    export_vlan_interfaces,
)
from export.writer import build_export
from parsers._data import get_interfaces
from parsers.interfaces import render_interfaces
from viewer_harness import render_text


def _build_export(vsys_xml: str, network_xml: str) -> dict:
    return build_export(
        ET.fromstring("<config version='11.1.0'/>"),
        ET.fromstring(f"<vsys>{vsys_xml}</vsys>"),
        None,
        ET.fromstring(f"<network>{network_xml}</network>"),
        "test.xml",
        "vsys1",
    )


def test_tunnel_bare_parent_collision_uses_next_free_name():
    root = ET.fromstring(
        "<network><interface><tunnel>"
        "<comment>GRT tunnel</comment>"
        "<interface-management-profile>tun-mgmt</interface-management-profile>"
        "<ip><entry name='10.0.0.1/32'/><entry name='2001:db8::1/128'/></ip>"
        "<units><entry name='tunnel.1'>"
        "<interface-management-profile>unit-mgmt</interface-management-profile>"
        "<ip><entry name='10.0.0.2/32'/></ip>"
        "</entry></units>"
        "</tunnel></interface></network>"
    )
    out, notes = export_tunnel_interfaces(root)
    assert out == [
        {
            "name": "tunnel.2",
            "comment": "GRT tunnel",
            "ip": [{"name": "10.0.0.1/32"}, {"name": "2001:db8::1/128"}],
        },
        {"name": "tunnel.1", "ip": [{"name": "10.0.0.2/32"}]},
    ]
    assert len(notes) == 1
    assert "normalized to 'tunnel.2'" in notes[0]
    assert "collision with existing 'tunnel.1'" in notes[0]
    assert "management profile" not in notes[0]


def test_tunnel_bare_parent_mgmt_only_omits_ips_carried_over_note():
    net_no_collision = ET.fromstring(
        "<network><interface><tunnel>"
        "<interface-management-profile>allow-ping</interface-management-profile>"
        "</tunnel></interface></network>"
    )
    items, notes = export_tunnel_interfaces(net_no_collision)
    assert items == [{"name": "tunnel.1"}]
    assert "interface_management_profile" not in items[0]
    assert notes == [
        "Bare 'tunnel' parent interface (no unit number) normalized to 'tunnel.1' "
        "— Verify unit assignment in SCM."
    ]
    assert "IPs carried over" not in notes[0]

    net_collision = ET.fromstring(
        "<network><interface><tunnel>"
        "<interface-management-profile>allow-ping</interface-management-profile>"
        "<units><entry name='tunnel.1'>"
        "<ip><entry name='10.0.0.1/30'/></ip>"
        "</entry></units>"
        "</tunnel></interface></network>"
    )
    items_col, notes_col = export_tunnel_interfaces(net_collision)
    by_name = {i["name"]: i for i in items_col}
    assert by_name["tunnel.2"] == {"name": "tunnel.2"}
    assert "interface_management_profile" not in by_name["tunnel.2"]
    assert len(notes_col) == 1
    assert "collision with existing 'tunnel.1'" in notes_col[0]
    assert "IPs carried over" not in notes_col[0]


def test_vlan_bare_parent_collision_uses_next_free_name():
    root = ET.fromstring(
        "<network><interface><vlan>"
        "<ip><entry name='10.0.0.1/24'/></ip>"
        "<units>"
        "<entry name='vlan.1'><ip><entry name='10.0.0.2/24'/></ip></entry>"
        "<entry name='vlan.2'><ip><entry name='10.0.0.3/24'/></ip></entry>"
        "</units>"
        "</vlan></interface></network>"
    )
    out, notes = export_vlan_interfaces(root)
    assert [iface["name"] for iface in out] == ["vlan.3", "vlan.1", "vlan.2"]
    assert out[0]["ip"] == [{"name": "10.0.0.1/24"}]
    assert "normalized to 'vlan.3'" in notes[0]


def test_loopback_bare_parent_keeps_ips_vr_and_routing_references():
    network_xml = """
    <interface>
      <loopback>
        <comment>Loopback0 GRT</comment>
        <interface-management-profile>grt-mgmt</interface-management-profile>
        <ip>
          <entry name="10.255.255.1/32"/>
          <entry name="2001:db8::1/128"/>
        </ip>
        <units>
          <entry name="loopback.1">
            <ip><entry name="10.255.255.2/32"/></ip>
          </entry>
        </units>
      </loopback>
    </interface>
    <virtual-router>
      <entry name="GRT">
        <interface><member>loopback</member><member>loopback.1</member></interface>
        <routing-table><ip><static-route>
          <entry name="via-loopback">
            <destination>192.0.2.0/24</destination>
            <interface>loopback</interface>
            <nexthop><ip-address>192.0.2.1</ip-address></nexthop>
          </entry>
        </static-route></ip></routing-table>
        <protocol>
          <bgp>
            <enable>yes</enable>
            <peer-group><entry name="pg-loop">
              <peer><entry name="peer-loop">
                <peer-as>65002</peer-as>
                <peer-address><ip>192.0.2.2</ip></peer-address>
                <local-address><interface>loopback</interface></local-address>
              </entry></peer>
            </entry></peer-group>
          </bgp>
          <ospf>
            <enable>yes</enable>
            <area><entry name="0.0.0.0">
              <interface><entry name="loopback"/></interface>
            </entry></area>
          </ospf>
        </protocol>
      </entry>
    </virtual-router>
    """
    vsys_xml = """
    <zone><entry name="trust">
      <network><layer3><member>loopback</member></layer3></network>
    </entry></zone>
    """

    data = _build_export(vsys_xml, network_xml)

    loopbacks = data["network"]["interfaces"]["loopback"]
    assert loopbacks == [
        {
            "name": "loopback.2",
            "comment": "Loopback0 GRT",
            "interface_management_profile": "grt-mgmt",
            "ip": [
                {"name": "10.255.255.1/32"},
                {"name": "2001:db8::1/128"},
            ],
        },
        {"name": "loopback.1", "ip": [{"name": "10.255.255.2/32"}]},
    ]

    assert data["zones"][0]["interfaces"] == ["loopback.2"]
    vr = data["network"]["virtual_routers"][0]
    assert vr["interfaces"] == ["loopback.2", "loopback.1"]
    assert vr["static_routes"][0]["interface"] == "loopback.2"
    assert vr["bgp"]["peer_groups"][0]["peers"][0]["local_interface"] == "loopback.2"
    assert vr["ospf"]["areas"][0]["interfaces"][0]["name"] == "loopback.2"

    messages = [w["message"] for w in data["migration_warnings"]]
    assert any(
        "Bare 'loopback' parent interface" in m
        and "normalized to 'loopback.2'" in m
        for m in messages
    )
    assert any(
        "Rewrote normalized bare parent interface member 'loopback' to 'loopback.2'"
        in m
        for m in messages
    )
    assert any(
        "static-route 'via-loopback'" in m and "'loopback.2'" in m
        for m in messages
    )
    assert any(
        "bgp peer 'peer-loop'" in m and "local_interface 'loopback' rewritten" in m
        for m in messages
    )
    assert any(
        "ospf area '0.0.0.0' interface 'loopback' rewritten" in m
        for m in messages
    )


def test_viewer_and_getter_show_raw_bare_parent_alongside_unit_1():
    network = ET.fromstring(
        "<network><interface><loopback>"
        "<comment>Loopback0 GRT</comment>"
        "<interface-management-profile>grt-mgmt</interface-management-profile>"
        "<ip><entry name='10.255.255.1/32'/></ip>"
        "<units><entry name='loopback.1'>"
        "<ip><entry name='10.255.255.2/32'/></ip>"
        "</entry></units>"
        "</loopback></interface></network>"
    )
    rows = get_interfaces(network)
    assert rows == [
        ("loopback", "loopback", "10.255.255.1/32", "", "Loopback0 GRT"),
        ("loopback.1", "loopback", "10.255.255.2/32", "", ""),
    ]
    rendered = render_text(render_interfaces, network)
    assert "loopback" in rendered
    assert "loopback.1" in rendered
    assert "loopback.2" not in rendered
    assert "Loopback0 GRT" in rendered


def test_unit_1_without_bare_parent_config_does_not_synthesize_unit_2_and_drops_stale_members():
    network_xml = """
    <interface>
      <loopback>
        <comment>parent comment only</comment>
        <units>
          <entry name="loopback.1">
            <ip><entry name="10.255.255.1/32"/></ip>
          </entry>
        </units>
      </loopback>
      <tunnel>
        <units>
          <entry name="tunnel.1">
            <ip><entry name="10.0.0.1/30"/></ip>
          </entry>
        </units>
      </tunnel>
      <vlan>
        <units>
          <entry name="vlan.1">
            <ip><entry name="10.10.10.1/24"/></ip>
          </entry>
        </units>
      </vlan>
    </interface>
    <virtual-router>
      <entry name="GRT">
        <interface>
          <member>loopback</member>
          <member>loopback.1</member>
          <member>tunnel</member>
          <member>tunnel.1</member>
        </interface>
      </entry>
    </virtual-router>
    """
    vsys_xml = """
    <zone><entry name="trust">
      <network><layer3>
        <member>loopback</member>
        <member>loopback.1</member>
        <member>tunnel</member>
        <member>tunnel.1</member>
      </layer3></network>
    </entry></zone>
    """

    data = _build_export(vsys_xml, network_xml)

    assert data["network"]["interfaces"]["loopback"] == [
        {"name": "loopback.1", "ip": [{"name": "10.255.255.1/32"}]},
    ]
    assert data["network"]["interfaces"]["tunnel"] == [
        {"name": "tunnel.1", "ip": [{"name": "10.0.0.1/30"}]},
    ]
    assert data["network"]["interfaces"]["vlan"] == [
        {"name": "vlan.1", "ip": [{"name": "10.10.10.1/24"}]},
    ]
    assert data["zones"][0]["interfaces"] == ["loopback.1", "tunnel.1"]
    assert data["network"]["virtual_routers"][0]["interfaces"] == [
        "loopback.1",
        "tunnel.1",
    ]

    drop_warnings = [
        w for w in data["migration_warnings"]
        if "Dropped bare parent" in w["message"]
    ]
    assert len(drop_warnings) == 4
    assert {w["object_path"] for w in drop_warnings} == {
        "zones/trust",
        "network/virtual_routers/GRT",
    }
    assert not any(
        "normalized to" in w["message"]
        or "Rewrote normalized bare parent" in w["message"]
        for w in data["migration_warnings"]
    )
