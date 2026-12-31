"""Unit tests for export_dos_protection_rules() — issue #79 coverage backfill.

Covers zone/source/destination/service members, action one-of mapping,
aggregate vs classified protection (profiles + rate thresholds), disabled
flag, log-setting/schedule/tags, and the non-rulebase fallback container.

Also covers both-mode rules (card 766643bb): SCM models DoS rule protection
as oneOf aggregate|classified, so a rule defining both modes keeps aggregate
(pre-existing precedence) and must surface the dropped classified content as
a migration note — build_export() must collect it into migration_warnings.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_dos_protection_rules
from export.writer import build_export
from export_fixtures import vsys_root


def _vsys(xml_str: str):
    return ET.fromstring(f"<vsys>{xml_str}</vsys>")


def _rules(inner: str) -> str:
    return f"<rulebase><dos><rules>{inner}</rules></dos></rulebase>"


class TestExportDosProtectionRules:
    def test_returns_empty_when_vsys_root_none(self):
        assert export_dos_protection_rules(None) == []

    def test_returns_empty_when_no_container(self):
        assert export_dos_protection_rules(_vsys("<rulebase><security/></rulebase>")) == []

    def test_returns_empty_when_no_entries(self):
        assert export_dos_protection_rules(_vsys(_rules(""))) == []

    def test_minimal_rule_defaults(self):
        out = export_dos_protection_rules(_vsys(_rules('<entry name="dos-bare"/>')))
        assert out == [{
            "name": "dos-bare",
            "disabled": False,
            "from": ["any"],
            "to": ["any"],
            "source": ["any"],
            "destination": ["any"],
            "source_user": ["any"],
            "service": ["any"],
            "action": {"deny": {}},
        }]

    def test_full_aggregate_rule(self):
        xml = _rules("""
        <entry name="dos-aggregate">
          <disabled>yes</disabled>
          <from><zone><member>untrust</member></zone></from>
          <to><zone><member>trust</member></zone></to>
          <source><member>any</member></source>
          <destination><member>web-server</member></destination>
          <source-user><member>any</member></source-user>
          <service><member>service-http</member></service>
          <action><protect/></action>
          <protection>
            <aggregate><profile>agg-profile</profile></aggregate>
          </protection>
          <log-setting>forward-to-panorama</log-setting>
          <schedule>business-hours</schedule>
          <tag><member>prod</member></tag>
        </entry>
        """)
        out = export_dos_protection_rules(_vsys(xml))
        assert out == [{
            "name": "dos-aggregate",
            "disabled": True,
            "from": ["untrust"],
            "to": ["trust"],
            "source": ["any"],
            "destination": ["web-server"],
            "source_user": ["any"],
            "service": ["service-http"],
            "action": {"protect": {}},
            "protection": {"aggregate": {"profile": "agg-profile"}},
            "log_setting": "forward-to-panorama",
            "schedule": "business-hours",
            "tag": ["prod"],
        }]

    def test_classified_protection_with_rates(self):
        xml = _rules("""
        <entry name="dos-classified">
          <action><allow/></action>
          <protection>
            <classified>
              <profile>cls-profile</profile>
              <alarm-rate>1000</alarm-rate>
              <activate-rate>2000</activate-rate>
              <maximal-rate>5000</maximal-rate>
            </classified>
          </protection>
        </entry>
        """)
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert rule["action"] == {"allow": {}}
        assert rule["protection"] == {"classified": {
            "profile": "cls-profile",
            "alarm-rate": 1000,
            "activate-rate": 2000,
            "maximal-rate": 5000,
        }}

    def test_classified_invalid_rate_skipped(self):
        xml = _rules("""
        <entry name="dos-bad-rate">
          <protection>
            <classified><alarm-rate>not-a-number</alarm-rate></classified>
          </protection>
        </entry>
        """)
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert rule["protection"] == {"classified": {}}

    def test_aggregate_without_profile(self):
        xml = _rules("""
        <entry name="dos-agg-noprof">
          <protection><aggregate/></protection>
        </entry>
        """)
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert rule["protection"] == {"aggregate": {}}

    def test_empty_protection_container_omitted(self):
        xml = _rules('<entry name="dos-noprot"><protection/></entry>')
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert "protection" not in rule

    def test_empty_action_container_omits_action(self):
        xml = _rules('<entry name="dos-noact"><action/></entry>')
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert "action" not in rule

    def test_deny_action_explicit(self):
        xml = _rules('<entry name="dos-deny"><action><deny/></action></entry>')
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert rule["action"] == {"deny": {}}
        assert "_migration_notes" not in rule

    def test_unknown_action_dropped_and_noted(self):
        xml = _rules('<entry name="dos-bad"><action><evil-action/></action></entry>')
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert "action" not in rule
        assert "action (evil-action)" in rule["_migration_notes"][0]

    def test_namespaced_action_dropped_and_noted(self):
        xml = _rules(
            '<entry name="dos-ns"><action xmlns:x="http://evil.example">'
            '<x:deny/></action></entry>'
        )
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert "action" not in rule
        assert "{http://evil.example}deny" in rule["_migration_notes"][0]

    def test_unknown_action_surfaced_as_build_export_warning(self):
        from export.writer import build_export

        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            _vsys(_rules('<entry name="dos-bad"><action><bogus-act/></action></entry>')),
            None,
            None,
            "test.xml",
            "vsys1",
        )
        rule = data["policy"]["dos_protection_rules"][0]
        assert "action" not in rule
        by_path = {w["object_path"]: w for w in data["migration_warnings"]}
        assert "policy/dos_protection_rules/dos-bad" in by_path
        assert "action (bogus-act)" in by_path["policy/dos_protection_rules/dos-bad"]["message"]
        assert by_path["policy/dos_protection_rules/dos-bad"]["severity"] == "warn"

    def test_disabled_no_is_false(self):
        xml = _rules('<entry name="dos-active"><disabled>no</disabled></entry>')
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert rule["disabled"] is False

    def test_fallback_container_without_rulebase(self):
        xml = """
        <dos><rules>
          <entry name="legacy-dos"><action><protect/></action></entry>
        </rules></dos>
        """
        out = export_dos_protection_rules(_vsys(xml))
        assert [r["name"] for r in out] == ["legacy-dos"]

    def test_rules_preserve_document_order(self):
        xml = _rules('<entry name="z-dos"/><entry name="a-dos"/>')
        out = export_dos_protection_rules(_vsys(xml))
        assert [r["name"] for r in out] == ["z-dos", "a-dos"]


class TestBothProtectionModes:
    """A rule carrying both <aggregate> and <classified> (card 766643bb).

    SCM's DoS rule API models protection as oneOf aggregate|classified, so
    only one mode can survive the export. Documented precedence: aggregate
    (the pre-existing behavior). The dropped classified content must be
    recorded as a _migration_notes entry, never silently lost.
    """

    BOTH_MODES_XML = """
    <entry name="dos-both">
      <from><zone><member>untrust</member></zone></from>
      <to><zone><member>trust</member></zone></to>
      <protection>
        <classified>
          <classification-criteria>
            <address>source-ip-only</address>
          </classification-criteria>
          <profile>SeagrantDDoS</profile>
        </classified>
        <aggregate>
          <profile>UA_2018</profile>
        </aggregate>
      </protection>
      <action><protect/></action>
      <disabled>yes</disabled>
    </entry>
    """

    def test_both_modes_keep_aggregate_protection(self):
        # oneOf-valid: exactly one protection mode in the export.
        out = export_dos_protection_rules(_vsys(_rules(self.BOTH_MODES_XML)))
        assert out[0]["protection"] == {"aggregate": {"profile": "UA_2018"}}

    def test_both_modes_note_names_dropped_classified(self):
        out = export_dos_protection_rules(_vsys(_rules(self.BOTH_MODES_XML)))
        notes = out[0]["_migration_notes"]
        assert len(notes) == 1
        note = notes[0]
        assert "classified" in note
        assert "SeagrantDDoS" in note
        assert "source-ip-only" in note
        assert "Recreate" in note

    def test_both_modes_note_pins_full_message(self):
        out = export_dos_protection_rules(_vsys(_rules(self.BOTH_MODES_XML)))
        assert out[0]["_migration_notes"] == [
            "SCM DoS rules carry one protection mode (aggregate OR "
            "classified, oneOf); this rule defines both. Keeping "
            "'aggregate'; dropped 'classified': profile 'SeagrantDDoS', "
            "classification-criteria address 'source-ip-only'. Recreate "
            "the classified settings manually in SCM."
        ]

    def test_both_modes_note_includes_rates(self):
        xml = _rules("""
        <entry name="dos-both-rates">
          <protection>
            <classified>
              <profile>cls-rates</profile>
              <alarm-rate>100</alarm-rate>
              <activate-rate>200</activate-rate>
              <maximal-rate>300</maximal-rate>
            </classified>
            <aggregate><profile>agg-rates</profile></aggregate>
          </protection>
        </entry>
        """)
        rule = export_dos_protection_rules(_vsys(xml))[0]
        assert rule["protection"] == {"aggregate": {"profile": "agg-rates"}}
        note = rule["_migration_notes"][0]
        assert "cls-rates" in note
        assert "alarm-rate 100" in note
        assert "activate-rate 200" in note
        assert "maximal-rate 300" in note

    def test_single_mode_rules_have_no_notes(self):
        aggregate_only = _rules(
            '<entry name="a"><protection>'
            '<aggregate><profile>p</profile></aggregate>'
            '</protection></entry>')
        classified_only = _rules(
            '<entry name="c"><protection>'
            '<classified><profile>p</profile></classified>'
            '</protection></entry>')
        for entry_xml in (aggregate_only, classified_only):
            rule = export_dos_protection_rules(_vsys(entry_xml))[0]
            assert "_migration_notes" not in rule


class TestBuildExportWarning:
    """build_export() must surface DoS rule notes in migration_warnings."""

    def _export(self, rules_inner: str) -> dict:
        root = ET.fromstring("<config version='11.1.0'/>")
        return build_export(
            root,
            vsys_root(_rules(rules_inner)),
            None,
            None,
            "dos-both.xml",
            "vsys1",
        )

    def test_warning_appears_with_rule_object_path(self):
        data = self._export(
            '<entry name="ProtectSeaGrant"><protection>'
            '<classified>'
            '<classification-criteria>'
            '<address>source-ip-only</address>'
            '</classification-criteria>'
            '<profile>SeagrantDDoS</profile>'
            '</classified>'
            '<aggregate><profile>UA_2018</profile></aggregate>'
            '</protection></entry>')
        warnings = [w for w in data["migration_warnings"]
                    if w["object_path"]
                    == "policy/dos_protection_rules/ProtectSeaGrant"]
        assert len(warnings) == 1
        assert warnings[0]["severity"] == "warn"
        assert "SeagrantDDoS" in warnings[0]["message"]
        assert "classified" in warnings[0]["message"]

    def test_single_mode_rule_produces_no_dos_warning(self):
        data = self._export(
            '<entry name="dos-ag"><protection>'
            '<aggregate><profile>UA_2018</profile></aggregate>'
            '</protection></entry>')
        warnings = [w for w in data["migration_warnings"]
                    if w["object_path"].startswith("policy/dos_protection_rules/")]
        assert warnings == []

    def test_both_modes_and_unknown_action_emit_two_distinct_warnings(self):
        data = self._export(
            '<entry name="dos-combo">'
            '<action><bogus-act/></action>'
            '<protection>'
            '<classified><profile>SeagrantDDoS</profile></classified>'
            '<aggregate><profile>UA_2018</profile></aggregate>'
            '</protection>'
            '</entry>')
        rule = data["policy"]["dos_protection_rules"][0]
        assert "action" not in rule
        assert rule["protection"] == {"aggregate": {"profile": "UA_2018"}}
        warnings = [w for w in data["migration_warnings"]
                    if w["object_path"] == "policy/dos_protection_rules/dos-combo"]
        assert len(warnings) == 2
        messages = [w["message"] for w in warnings]
        assert any("SeagrantDDoS" in m for m in messages)
        assert any("action (bogus-act)" in m for m in messages)
