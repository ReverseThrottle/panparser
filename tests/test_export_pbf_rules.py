"""Field-asserting tests for export_pbf_rules() — issue #92 backfill.

Covers all three PBF actions (forward / discard / no-pbf) and the forward
sub-fields (egress interface, next-hop IP). Source zones are the nested
PAN-OS ``<from><zone><member>`` shape (same path the viewer reads).
"""
from __future__ import annotations

from export.objects import export_pbf_rules
from export_fixtures import vsys_root
from viewer_harness import sample_roots


def _rules(inner: str) -> str:
    return f"<rulebase><pbf><rules>{inner}</rules></pbf></rulebase>"


class TestExportPbfRules:
    def test_none_root(self):
        assert export_pbf_rules(None) == []

    def test_missing_container(self):
        assert export_pbf_rules(vsys_root("<rulebase><security/></rulebase>")) == []

    def test_full_forward_rule(self):
        root = vsys_root(_rules("""
        <entry name="pbf-isp2">
          <from><zone><member>trust</member><member>dmz</member></zone></from>
          <source><member>10.10.0.0/16</member></source>
          <destination><member>any</member></destination>
          <application><member>web-browsing</member></application>
          <service><member>service-https</member></service>
          <action><forward>
            <egress-interface>ethernet1/2</egress-interface>
            <nexthop><ip-address>192.0.2.1</ip-address></nexthop>
          </forward></action>
          <description>send web traffic via ISP2</description>
          <disabled>yes</disabled>
          <tag><member>prod</member></tag>
        </entry>
        """))
        assert export_pbf_rules(root) == [{
            "name": "pbf-isp2",
            "from_": {"zone": ["trust", "dmz"]},
            "source": ["10.10.0.0/16"],
            "destination": ["any"],
            "application": ["web-browsing"],
            "service": ["service-https"],
            "action": {"forward": {
                "egress_interface": "ethernet1/2",
                "nexthop": {"ip_address": "192.0.2.1"},
            }},
            "disabled": True,
            "tag": ["prod"],
            "description": "send web traffic via ISP2",
        }]

    def test_forward_partial_and_empty(self):
        root = vsys_root(_rules("""
        <entry name="iface-only"><action><forward><egress-interface>ethernet1/3</egress-interface></forward></action></entry>
        <entry name="nexthop-only"><action><forward><nexthop><ip-address>192.0.2.9</ip-address></nexthop></forward></action></entry>
        <entry name="forward-empty"><action><forward/></action></entry>
        """))
        out = export_pbf_rules(root)
        assert out[0]["action"] == {"forward": {"egress_interface": "ethernet1/3"}}
        assert out[1]["action"] == {"forward": {"nexthop": {"ip_address": "192.0.2.9"}}}
        assert out[2]["action"] == {"forward": {}}

    def test_discard_and_no_pbf_actions(self):
        root = vsys_root(_rules("""
        <entry name="drop"><action><discard/></action></entry>
        <entry name="bypass"><action><no-pbf/></action></entry>
        """))
        out = export_pbf_rules(root)
        assert out[0]["action"] == {"discard": {}}
        assert out[1]["action"] == {"no_pbf": {}}

    def test_minimal_rule_defaults_and_no_action(self):
        root = vsys_root(_rules('<entry name="bare"/>'))
        assert export_pbf_rules(root) == [{
            "name": "bare",
            "from_": {"zone": ["any"]},
            "source": ["any"], "destination": ["any"],
            "application": ["any"], "service": ["any"],
        }]

    def test_document_order_preserved(self):
        root = vsys_root(_rules('<entry name="z-pbf"/><entry name="a-pbf"/>'))
        assert [r["name"] for r in export_pbf_rules(root)] == ["z-pbf", "a-pbf"]

    def test_nested_panos_from_zone_member(self):
        """Real PAN-OS PBF XML nests zones under from/zone/member.

        The flat from/member path never matches, so the exporter used to
        silently widen every rule to from_.zone == ["any"].
        """
        root = vsys_root(_rules("""
        <entry name="pbf-forward">
          <from><zone><member>trust</member><member>dmz</member></zone></from>
          <source><member>host-web</member></source>
          <destination><member>any</member></destination>
          <application><member>web-browsing</member></application>
          <service><member>service-https</member></service>
          <action><forward><egress-interface>ethernet1/2</egress-interface></forward></action>
        </entry>
        """))
        assert export_pbf_rules(root)[0]["from_"] == {"zone": ["trust", "dmz"]}

    def test_empty_from_element_defaults_to_any(self):
        root = vsys_root(_rules('<entry name="empty-from"><from/></entry>'))
        assert export_pbf_rules(root)[0]["from_"] == {"zone": ["any"]}

    def test_sample_config_pbf_from_zones(self):
        """Canonical sample (tests/sample_config.py) uses from/zone/member."""
        vsys, _shared, _network = sample_roots()
        rules = {r["name"]: r for r in export_pbf_rules(vsys)}
        assert rules["pbf-forward"]["from_"] == {"zone": ["trust"]}
        assert rules["pbf-discard"]["from_"] == {"zone": ["trust"]}
        assert rules["pbf-noaction"]["from_"] == {"zone": ["trust"]}
