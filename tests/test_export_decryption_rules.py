"""Unit tests for export_decryption_rules() — issue #79 coverage backfill.

Covers action defaults, zone/address/user/category/service members, the
PAN-OS <type> mapping (child-element and text forms plus unknown-type
fallback), profile, disabled/tags/description, and the Panorama log-setting
suppression rule.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from export.objects import export_decryption_rules


def _vsys(xml_str: str):
    return ET.fromstring(f"<vsys>{xml_str}</vsys>")


def _rules(inner: str) -> str:
    return f"<rulebase><decryption><rules>{inner}</rules></decryption></rulebase>"


class TestExportDecryptionRules:
    def test_returns_empty_when_vsys_root_none(self):
        assert export_decryption_rules(None) == []

    def test_returns_empty_when_no_container(self):
        assert export_decryption_rules(_vsys("<rulebase><security/></rulebase>")) == []

    def test_returns_empty_when_no_entries(self):
        assert export_decryption_rules(_vsys(_rules(""))) == []

    def test_minimal_rule_defaults(self):
        out = export_decryption_rules(_vsys(_rules('<entry name="dec-bare"/>')))
        assert out == [{
            "name": "dec-bare",
            "action": "no-decrypt",
            "from": ["any"],
            "to": ["any"],
            "source": ["any"],
            "destination": ["any"],
            "source_user": ["any"],
            "category": ["any"],
            "service": ["any"],
        }]

    def test_full_rule_with_child_element_type(self):
        xml = _rules("""
        <entry name="decrypt-outbound">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>internal-net</member></source>
          <destination><member>any</member></destination>
          <source-user><member>corp\\users</member></source-user>
          <category><member>financial-services</member></category>
          <service><member>service-https</member></service>
          <action>decrypt</action>
          <type><ssl-forward-proxy/></type>
          <profile>decryption-profile-1</profile>
          <description>Inspect outbound TLS</description>
          <log-setting>forward-to-panorama</log-setting>
          <tag><member>prod</member></tag>
        </entry>
        """)
        out = export_decryption_rules(_vsys(xml))
        assert out == [{
            "name": "decrypt-outbound",
            "action": "decrypt",
            "from": ["trust"],
            "to": ["untrust"],
            "source": ["internal-net"],
            "destination": ["any"],
            "source_user": ["corp\\users"],
            "category": ["financial-services"],
            "service": ["service-https"],
            "type": {"ssl_forward_proxy": {}},
            "profile": "decryption-profile-1",
            "tag": ["prod"],
            "description": "Inspect outbound TLS",
            "log_setting": "forward-to-panorama",
        }]

    def test_type_as_text_value(self):
        xml = _rules("""
        <entry name="inbound">
          <type>ssl-inbound-inspection</type>
          <action>decrypt</action>
        </entry>
        """)
        rule = export_decryption_rules(_vsys(xml))[0]
        assert rule["type"] == {"ssl_inbound_inspection": {}}

    def test_all_known_type_mappings(self):
        for panos_type, scm_key in (
            ("ssl-forward-proxy", "ssl_forward_proxy"),
            ("ssl-inbound-inspection", "ssl_inbound_inspection"),
            ("ssl-no-proxy", "ssl_no_proxy"),
            ("ssh-proxy", "ssh_proxy"),
        ):
            xml = _rules(f'<entry name="t"><type><{panos_type}/></type></entry>')
            rule = export_decryption_rules(_vsys(xml))[0]
            assert rule["type"] == {scm_key: {}}, panos_type

    def test_unknown_type_text_dropped_and_noted(self):
        xml = _rules('<entry name="future"><type>some-new-type</type></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert "type" not in rule
        assert "type (some-new-type)" in rule["_migration_notes"][0]

    def test_unknown_type_child_tag_dropped_and_noted(self):
        xml = _rules('<entry name="future-child"><type><evil-type/></type></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert "type" not in rule
        assert "type (evil-type)" in rule["_migration_notes"][0]

    def test_namespaced_type_tag_dropped_and_noted(self):
        xml = _rules(
            '<entry name="ns-type"><type xmlns:x="http://evil.example">'
            '<x:ssl-forward-proxy/></type></entry>'
        )
        rule = export_decryption_rules(_vsys(xml))[0]
        assert "type" not in rule
        assert "{http://evil.example}ssl-forward-proxy" in rule["_migration_notes"][0]

    def test_empty_type_element_omits_type_without_note(self):
        xml = _rules('<entry name="empty-type"><type/></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert "type" not in rule
        assert "_migration_notes" not in rule

    def test_unknown_type_surfaced_as_build_export_warning(self):
        from export.writer import build_export

        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            _vsys(_rules('<entry name="bad-dec"><type><bogus-proxy/></type></entry>')),
            None,
            None,
            "test.xml",
            "vsys1",
        )
        rule = data["policy"]["decryption_rules"][0]
        assert "type" not in rule
        by_path = {w["object_path"]: w for w in data["migration_warnings"]}
        assert "policy/decryption_rules/bad-dec" in by_path
        assert "type (bogus-proxy)" in by_path["policy/decryption_rules/bad-dec"]["message"]
        assert by_path["policy/decryption_rules/bad-dec"]["severity"] == "warn"

    def test_no_type_element_omits_type(self):
        xml = _rules('<entry name="notype"><action>no-decrypt</action></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert "type" not in rule

    def test_disabled_rule(self):
        xml = _rules('<entry name="off"><disabled>yes</disabled></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert rule["disabled"] is True

    @pytest.mark.parametrize(
        ("tag", "key", "other_key"),
        [
            ("log-fail", "log_fail", "log_success"),
            ("log-success", "log_success", "log_fail"),
        ],
    )
    @pytest.mark.parametrize(("value", "expected"), [("yes", True), ("no", False)])
    def test_log_flag_emits_boolean(self, tag, key, other_key, value, expected):
        xml = _rules(f'<entry name="log-rule"><{tag}>{value}</{tag}></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert rule[key] is expected
        assert other_key not in rule

    @pytest.mark.parametrize(
        ("present_tag", "present_key", "absent_key"),
        [
            ("log-fail", "log_fail", "log_success"),
            ("log-success", "log_success", "log_fail"),
        ],
    )
    def test_log_flag_absent_omits_key(self, present_tag, present_key, absent_key):
        xml = _rules(
            f'<entry name="one"><{present_tag}>yes</{present_tag}></entry>'
            '<entry name="none"><description>plain</description></entry>'
        )
        one, none = export_decryption_rules(_vsys(xml))
        assert one[present_key] is True
        assert absent_key not in one
        assert absent_key not in none

    def test_panorama_log_setting_suppressed(self):
        """log-setting 'Panorama' is the PAN-OS default forwarding shorthand
        and is intentionally not exported as a named log-setting object."""
        xml = _rules('<entry name="pan-log"><log-setting>Panorama</log-setting></entry>')
        rule = export_decryption_rules(_vsys(xml))[0]
        assert "log_setting" not in rule

    def test_rules_preserve_document_order(self):
        xml = _rules("""
        <entry name="z-rule"/>
        <entry name="a-rule"/>
        """)
        out = export_decryption_rules(_vsys(xml))
        assert [r["name"] for r in out] == ["z-rule", "a-rule"]
