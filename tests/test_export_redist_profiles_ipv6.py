"""Regression tests for issue #141: PAN-OS <redist-profile-ipv6> export.

IPv6 BGP redistribution profiles live under protocol/redist-profile-ipv6
next to the IPv4 protocol/redist-profile container. The pinned
pan-scm-sdk==0.14.0 BgpRedistributionProfile only models an ``ipv4``
container and forbids extra fields, so IPv6 profiles have no SCM shape.
They are exported into the sibling bgp.redist_profiles_ipv6 field for
reference only (bgp.redist_profiles stays IPv4-only) and produce
migration warnings naming the IPv6 redist rules that depend on them.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.writer import build_export
from export_fixtures import network_root, shared_root, vsys_root

VR_XML = (
    "<virtual-router><entry name='default'>"
    "<protocol>"
    "<bgp>"
    "<enable>yes</enable>"
    "<redist-rules>"
    "<entry name='Redist-DefaultRT-v6'>"
    "<address-family-identifier>ipv6</address-family-identifier>"
    "<route-table>unicast</route-table>"
    "<enable>yes</enable>"
    "<set-origin>incomplete</set-origin>"
    "</entry>"
    "</redist-rules>"
    "</bgp>"
    "<redist-profile>"
    "<entry name='Redist-IPv4'>"
    "<action><redist/></action>"
    "<priority>10</priority>"
    "<filter>"
    "<type><member>static</member></type>"
    "<destination><member>0.0.0.0/0</member></destination>"
    "</filter>"
    "</entry>"
    "</redist-profile>"
    "<redist-profile-ipv6>"
    "<entry name='Redist-DefaultRT-v6'>"
    "<filter>"
    "<ospfv3><path-type><member>ext-1</member></path-type></ospfv3>"
    "<type><member>ospfv3</member></type>"
    "<destination><member>::/0</member></destination>"
    "</filter>"
    "<priority>30</priority>"
    "<action><redist/></action>"
    "</entry>"
    "<entry name='Redist-NoText'>"
    "<filter>"
    "<type><member>connected</member></type>"
    "</filter>"
    "<priority>20</priority>"
    "<action>no-redist</action>"
    "</entry>"
    "<entry name='Redist-NoChild'>"
    "<action><no-redist/></action>"
    "<priority>15</priority>"
    "</entry>"
    "</redist-profile-ipv6>"
    "</protocol>"
    "</entry></virtual-router>"
)


def _export(vr_xml: str = VR_XML) -> dict:
    return build_export(
        ET.fromstring("<config version='11.1.0'/>"),
        vsys_root(""),
        shared_root(""),
        network_root(vr_xml),
        "redist-ipv6.xml",
        "vsys1",
    )


def _bgp(data: dict) -> dict:
    return data["network"]["virtual_routers"][0]["bgp"]


def _vr_warnings(data: dict) -> list[dict]:
    return [
        w for w in data["migration_warnings"]
        if w["object_path"].startswith("network/virtual_routers/")
    ]


class TestIpv6RedistProfileExport:
    def test_ospfv3_profile_exported_in_sibling_field(self):
        bgp = _bgp(_export())
        assert bgp["redist_profiles_ipv6"] == [
            {
                "name": "Redist-DefaultRT-v6",
                "priority": 30,
                "action": "redist",
                "filter_types": ["ospfv3"],
                "filter_destinations": ["::/0"],
            },
            {
                "name": "Redist-NoText",
                "priority": 20,
                "action": "no-redist",
                "filter_types": ["connected"],
                "filter_destinations": [],
            },
            {
                "name": "Redist-NoChild",
                "priority": 15,
                "action": "no-redist",
                "filter_types": [],
                "filter_destinations": [],
            },
        ]

    def test_ipv4_profiles_field_not_mutated(self):
        bgp = _bgp(_export())
        assert bgp["redist_profiles"] == [{
            "name": "Redist-IPv4",
            "priority": 10,
            "action": "redist",
            "filter_types": ["static"],
            "filter_destinations": ["0.0.0.0/0"],
        }]

    def test_ipv6_rules_stay_consistent_with_exported_profiles(self):
        bgp = _bgp(_export())
        rules = {r["name"]: r for r in bgp["redist_rules"]}
        profile_names = {p["name"] for p in bgp["redist_profiles_ipv6"]}
        v6_rules = [
            r for r in rules.values()
            if r["address_family_identifier"] == "ipv6"
        ]
        assert [r["name"] for r in v6_rules] == ["Redist-DefaultRT-v6"]
        assert v6_rules[0]["name"] in profile_names

    def test_empty_vr_has_empty_ipv6_profile_list(self):
        data = _export("<virtual-router><entry name='bare'/></virtual-router>")
        assert _bgp(data)["redist_profiles_ipv6"] == []

    def test_non_numeric_priority_falls_back_to_zero(self):
        vr_xml = (
            "<virtual-router><entry name='default'><protocol>"
            "<bgp><enable>yes</enable></bgp>"
            "<redist-profile>"
            "<entry name='Redist-BadPri'>"
            "<action><redist/></action>"
            "<priority>high</priority>"
            "</entry>"
            "</redist-profile>"
            "<redist-profile-ipv6>"
            "<entry name='Redist-BadPri-v6'>"
            "<action><no-redist/></action>"
            "<priority>not-a-number</priority>"
            "</entry>"
            "</redist-profile-ipv6>"
            "</protocol></entry></virtual-router>"
        )
        bgp = _bgp(_export(vr_xml))
        assert bgp["redist_profiles"] == [{
            "name": "Redist-BadPri",
            "priority": 0,
            "action": "redist",
            "filter_types": [],
            "filter_destinations": [],
        }]
        assert bgp["redist_profiles_ipv6"] == [{
            "name": "Redist-BadPri-v6",
            "priority": 0,
            "action": "no-redist",
            "filter_types": [],
            "filter_destinations": [],
        }]


class TestIpv6RedistProfileWarnings:
    def test_warning_names_profile_and_dependent_rule(self):
        warnings = _vr_warnings(_export())
        matching = [
            w for w in warnings
            if "redist-profile-ipv6 'Redist-DefaultRT-v6'" in w["message"]
        ]
        assert len(matching) == 1
        w = matching[0]
        assert w["severity"] == "warn"
        assert w["object_path"] == "network/virtual_routers/default"
        assert "no SCM representation" in w["message"]
        assert "bgp.redist_profiles_ipv6" in w["message"]
        assert "IPv6 redist rule 'Redist-DefaultRT-v6'" in w["message"]
        assert "recreate manually" in w["message"]

    def test_profile_without_matching_rule_still_warns(self):
        warnings = _vr_warnings(_export())
        matching = [
            w for w in warnings
            if "redist-profile-ipv6 'Redist-NoText'" in w["message"]
        ]
        assert len(matching) == 1
        assert "no SCM representation" in matching[0]["message"]
        assert "IPv6 redist rule" not in matching[0]["message"]

    def test_ipv4_profile_keeps_existing_separate_object_warning(self):
        warnings = _vr_warnings(_export())
        matching = [
            w for w in warnings
            if "redist-profile 'Redist-IPv4'" in w["message"]
        ]
        assert len(matching) == 1
        assert "bgp_redistribution_profile" in matching[0]["message"]
