"""Unit tests for export_security_rules() — issue #79 coverage backfill.

Covers source/destination zones+addresses, application/service, action,
disabled/negate flags, security profile settings (group and per-profile),
log forwarding, tags/description, and the any/application-default defaults.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_security_rules


def _vsys(xml_str: str):
    return ET.fromstring(f"<vsys>{xml_str}</vsys>")


class TestExportSecurityRules:
    def test_returns_empty_when_vsys_root_none(self):
        assert export_security_rules(None) == []

    def test_returns_empty_when_no_rules_container(self):
        assert export_security_rules(_vsys("<rulebase><nat/></rulebase>")) == []

    def test_returns_empty_when_container_has_no_entries(self):
        assert export_security_rules(_vsys("<rulebase><security><rules/></security></rulebase>")) == []

    def test_full_rule_field_mapping(self):
        xml = """
        <rulebase>
          <security>
            <rules>
              <entry name="allow-web">
                <from><member>trust</member></from>
                <to><member>untrust</member></to>
                <source><member>internal-net</member></source>
                <destination><member>web-server</member></destination>
                <application><member>ssl</member><member>web-browsing</member></application>
                <service><member>service-https</member></service>
                <action>allow</action>
                <description>Outbound web access</description>
                <log-setting>forward-to-panorama</log-setting>
                <tag><member>prod</member></tag>
                <category><member>any</member></category>
                <source-user><member>corp\\users</member></source-user>
                <profile-setting>
                  <profiles>
                    <virus><member>default</member></virus>
                    <spyware><member>strict</member></spyware>
                    <vulnerability><member>strict</member></vulnerability>
                    <url-filtering><member>default</member></url-filtering>
                    <file-blocking><member>basic-file-blocking</member></file-blocking>
                    <wildfire-analysis><member>default</member></wildfire-analysis>
                    <data-filtering><member>sensitive-data</member></data-filtering>
                  </profiles>
                </profile-setting>
              </entry>
            </rules>
          </security>
        </rulebase>
        """
        out = export_security_rules(_vsys(xml))
        assert out == [{
            "name": "allow-web",
            "action": "allow",
            "source_zone": ["trust"],
            "destination_zone": ["untrust"],
            "source": ["internal-net"],
            "destination": ["web-server"],
            "application": ["ssl", "web-browsing"],
            "service": ["service-https"],
            "category": ["any"],
            "source_user": ["corp\\users"],
            "tag": ["prod"],
            "description": "Outbound web access",
            "log_setting": "forward-to-panorama",
            "profile_setting": {
                "virus": ["default"],
                "spyware": ["strict"],
                "vulnerability": ["strict"],
                "url_filtering": ["default"],
                "file_blocking": ["basic-file-blocking"],
                "wildfire_analysis": ["default"],
                "data_filtering": ["sensitive-data"],
            },
        }]

    def test_minimal_rule_gets_any_defaults(self):
        xml = """
        <rulebase><security><rules>
          <entry name="bare-rule"/>
        </rules></security></rulebase>
        """
        out = export_security_rules(_vsys(xml))
        assert out == [{
            "name": "bare-rule",
            "action": "allow",
            "source_zone": ["any"],
            "destination_zone": ["any"],
            "source": ["any"],
            "destination": ["any"],
            "application": ["any"],
            "service": ["application-default"],
            "category": ["any"],
            "source_user": ["any"],
        }]

    def test_deny_action_and_disabled_and_negations(self):
        xml = """
        <rulebase><security><rules>
          <entry name="block-quic">
            <action>deny</action>
            <disabled>yes</disabled>
            <negate-source>yes</negate-source>
            <negate-destination>yes</negate-destination>
          </entry>
        </rules></security></rulebase>
        """
        rule = export_security_rules(_vsys(xml))[0]
        assert rule["action"] == "deny"
        assert rule["disabled"] is True
        assert rule["negate_source"] is True
        assert rule["negate_destination"] is True

    def test_disabled_no_and_negate_no_omit_keys(self):
        xml = """
        <rulebase><security><rules>
          <entry name="active">
            <disabled>no</disabled>
            <negate-source>no</negate-source>
            <negate-destination>no</negate-destination>
          </entry>
        </rules></security></rulebase>
        """
        rule = export_security_rules(_vsys(xml))[0]
        assert "disabled" not in rule
        assert "negate_source" not in rule
        assert "negate_destination" not in rule

    def test_profile_setting_group_wins_over_profiles(self):
        xml = """
        <rulebase><security><rules>
          <entry name="grouped">
            <profile-setting>
              <group><member>standard-profile-group</member></group>
              <profiles><virus><member>default</member></virus></profiles>
            </profile-setting>
          </entry>
        </rules></security></rulebase>
        """
        rule = export_security_rules(_vsys(xml))[0]
        assert rule["profile_setting"] == {"group": ["standard-profile-group"]}

    def test_empty_profiles_container_omits_profile_setting(self):
        xml = """
        <rulebase><security><rules>
          <entry name="no-profiles"><profile-setting><profiles/></profile-setting></entry>
        </rules></security></rulebase>
        """
        rule = export_security_rules(_vsys(xml))[0]
        assert "profile_setting" not in rule

    def test_fallback_container_without_rulebase(self):
        """Some configs place security/rules directly under the vsys root."""
        xml = """
        <security><rules>
          <entry name="legacy"><action>drop</action></entry>
        </rules></security>
        """
        out = export_security_rules(_vsys(xml))
        assert len(out) == 1
        assert out[0]["name"] == "legacy"
        assert out[0]["action"] == "drop"

    def test_rules_preserve_document_order(self):
        xml = """
        <rulebase><security><rules>
          <entry name="z-first"><action>allow</action></entry>
          <entry name="a-second"><action>deny</action></entry>
        </rules></security></rulebase>
        """
        out = export_security_rules(_vsys(xml))
        assert [r["name"] for r in out] == ["z-first", "a-second"]

    def test_log_start_log_end_yes_no_emitted_as_booleans(self):
        """#146: per-rule session start/end logging maps to SCM booleans."""
        xml = """
        <rulebase><security><rules>
          <entry name="all-yes"><log-start>yes</log-start><log-end>yes</log-end></entry>
          <entry name="all-no"><log-start>no</log-start><log-end>no</log-end></entry>
          <entry name="mixed"><log-start>yes</log-start><log-end>no</log-end></entry>
        </rules></security></rulebase>
        """
        rules = {r["name"]: r for r in export_security_rules(_vsys(xml))}
        assert rules["all-yes"]["log_start"] is True
        assert rules["all-yes"]["log_end"] is True
        assert rules["all-no"]["log_start"] is False
        assert rules["all-no"]["log_end"] is False
        assert rules["mixed"]["log_start"] is True
        assert rules["mixed"]["log_end"] is False

    def test_log_start_log_end_absent_omit_keys(self):
        xml = """
        <rulebase><security><rules>
          <entry name="no-logging-tags">
            <action>allow</action>
            <log-setting>forward-to-panorama</log-setting>
          </entry>
        </rules></security></rulebase>
        """
        rule = export_security_rules(_vsys(xml))[0]
        assert "log_start" not in rule
        assert "log_end" not in rule
        assert rule["log_setting"] == "forward-to-panorama"

    def test_log_start_and_log_end_are_independent(self):
        xml = """
        <rulebase><security><rules>
          <entry name="start-only"><log-start>yes</log-start></entry>
          <entry name="end-only"><log-end>no</log-end></entry>
        </rules></security></rulebase>
        """
        rules = {r["name"]: r for r in export_security_rules(_vsys(xml))}
        assert rules["start-only"]["log_start"] is True
        assert "log_end" not in rules["start-only"]
        assert "log_start" not in rules["end-only"]
        assert rules["end-only"]["log_end"] is False

    def test_logging_tag_counts_on_mixed_fixture(self):
        """Synthetic equivalent of the #146 sample: every tagged rule keeps its flag."""
        xml = """
        <rulebase><security><rules>
          <entry name="r1"><log-start>yes</log-start><log-end>no</log-end></entry>
          <entry name="r2"><log-start>yes</log-start></entry>
          <entry name="r3"><log-start>no</log-start><log-end>yes</log-end></entry>
          <entry name="r4"><log-end>no</log-end></entry>
          <entry name="r5"/>
        </rules></security></rulebase>
        """
        out = export_security_rules(_vsys(xml))
        assert sum("log_start" in r for r in out) == 3
        assert sum("log_end" in r for r in out) == 3
        assert sum(r.get("log_start") is True for r in out) == 2
        assert sum(r.get("log_end") is False for r in out) == 2
        assert "log_start" not in out[-1] and "log_end" not in out[-1]

    def test_build_export_carries_logging_flags(self):
        """End-to-end wiring: build_export surfaces log_start/log_end in policy."""
        from export.writer import build_export

        root = ET.fromstring("<config version='11.0.0'/>")
        vsys = _vsys("""
        <rulebase><security><rules>
          <entry name="logged">
            <action>allow</action>
            <log-setting>forward-to-panorama</log-setting>
            <log-start>yes</log-start>
            <log-end>no</log-end>
          </entry>
        </rules></security></rulebase>
        """)
        data = build_export(root, vsys, None, None, "x.xml", "vsys1")
        rule = data["policy"]["security_rules"][0]
        assert rule["log_start"] is True
        assert rule["log_end"] is False
        assert rule["log_setting"] == "forward-to-panorama"
