"""Unit tests for parsers.routing."""
from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest
from rich.console import Console

from parsers import _data
from parsers.routing import _extract_nexthop, _ip_sort_key, render_routing


def _route(xml_str: str):
    """Wrap a fragment in an <entry> root and return the element."""
    return ET.fromstring(f'<entry name="r">{xml_str}</entry>')


def _network_with_routes(routes: list[tuple[str, str]]) -> ET.Element:
    entries = "".join(
        f'<entry name="{name}">'
        f"<destination>{dest}</destination>"
        f"<nexthop><ip-address>10.0.0.1</ip-address></nexthop>"
        f"</entry>"
        for name, dest in routes
    )
    return ET.fromstring(
        "<network><virtual-router><entry name='vr-default'>"
        f"<routing-table><ip><static-route>{entries}</static-route></ip></routing-table>"
        "</entry></virtual-router></network>"
    )


class TestExtractNexthop:
    def test_repro_from_issue_52(self):
        xml = """
        <interface>tunnel.137</interface>
        <metric>10</metric>
        <destination>0.0.0.0/0</destination>
        """

        assert _extract_nexthop(_route(xml)) == ("", "tunnel.137")

    def test_nexthop_ip_address_with_interface(self):
        xml = """
        <nexthop><ip-address>192.168.10.1</ip-address></nexthop>
        <interface>ethernet1/8</interface>
        """

        assert _extract_nexthop(_route(xml)) == (
            "192.168.10.1",
            "ethernet1/8",
        )

    def test_nexthop_discard(self):
        xml = "<nexthop><discard/></nexthop>"

        assert _extract_nexthop(_route(xml)) == ("[dim]discard[/dim]", "")

    def test_nexthop_next_vr(self):
        xml = "<nexthop><next-vr>other-vr</next-vr></nexthop>"

        assert _extract_nexthop(_route(xml)) == ("vr:other-vr", "")

    def test_no_nexthop_and_no_interface(self):
        assert _extract_nexthop(_route("<metric>10</metric>")) == ("", "")


class TestIpSortKey:
    @pytest.mark.parametrize(
        "dest",
        [
            f"{'1' * 5000}.1.2.3",
            f"10.{'1' * 5000}.2.3",
            f"10.1.{'1' * 5000}.3",
            f"10.1.2.{'1' * 5000}",
            f"10.1.2.3/{'1' * 5000}",
            f"{'1' * 5000}.1.2.3/24",
        ],
    )
    def test_overlong_numeric_fields_return_fallback(self, dest):
        assert _ip_sort_key(dest) == (999, 999, 999, 999, 999)

    def test_valid_ipv4_destinations_keep_ordering(self):
        dests = [
            "192.168.1.0/24",
            "10.0.0.1",
            "0.0.0.0/0",
            "10.0.0.2/8",
            "10.0.0.1/8",
            "10.0.0.1/24",
            "255.255.255.255/32",
        ]
        assert sorted(dests, key=_ip_sort_key) == [
            "0.0.0.0/0",
            "10.0.0.1/8",
            "10.0.0.1/24",
            "10.0.0.1",
            "10.0.0.2/8",
            "192.168.1.0/24",
            "255.255.255.255/32",
        ]

    def test_out_of_range_ipv4_values_return_fallback(self):
        assert _ip_sort_key("256.0.0.1/24") == (999, 999, 999, 999, 999)
        assert _ip_sort_key("10.0.0.1/33") == (999, 999, 999, 999, 999)
        assert _ip_sort_key("10.0.0.1/") == (999, 999, 999, 999, 999)

    def test_get_routing_sorts_overlong_destination_as_fallback(self):
        overlong = f"{'1' * 5000}.1.2.3"
        network = _network_with_routes([
            ("overlong", overlong),
            ("lan", "192.168.1.0/24"),
            ("default", "0.0.0.0/0"),
            ("corp", "10.0.0.0/8"),
        ])

        rows = _data.get_routing(network)

        assert [r[1] for r in rows] == ["default", "corp", "lan", "overlong"]

    def test_render_routing_handles_overlong_destination(self):
        overlong = f"{'1' * 5000}.1.2.3"
        network = _network_with_routes([
            ("overlong", overlong),
            ("default", "0.0.0.0/0"),
        ])
        console = Console(record=True, width=120)

        render_routing(network, console)
        out = console.export_text()

        assert "default" in out
        assert "0.0.0.0/0" in out
        assert "overlong" in out
