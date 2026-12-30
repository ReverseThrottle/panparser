"""Tests for export_app_override_rules() — issue #46.

Application override rules were parsed for the viewer but never exported.
The exported shape mirrors scm.models.security.app_override_rules's
AppOverrideRuleBaseModel: flat List[str] zones under "from"/"to" (aliases of
from_/to_) — NOT the nested {"zone": [...]} shape PbfRule.from_ uses.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_app_override_rules
from export_fixtures import vsys_root


def _rules(inner: str) -> str:
    return f"<rulebase><application-override><rules>{inner}</rules></application-override></rulebase>"


class TestExportAppOverrideRules:
    def test_none_root(self):
        assert export_app_override_rules(None) == []

    def test_missing_container(self):
        assert export_app_override_rules(vsys_root("<rulebase><security/></rulebase>")) == []

    def test_empty_rules_container(self):
        assert export_app_override_rules(vsys_root(_rules(""))) == []

    def test_full_rule(self):
        root = vsys_root(_rules("""
        <entry name="sip-override">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>10.0.0.0/8</member><member>192.0.2.0/24</member></source>
          <destination><member>host-web</member></destination>
          <protocol>tcp</protocol>
          <port>5060-5061</port>
          <application>sip</application>
          <description>send SIP to proxy</description>
          <disabled>yes</disabled>
          <tag><member>prod</member></tag>
        </entry>
        """))
        assert export_app_override_rules(root) == [{
            "name": "sip-override",
            "application": "sip",
            "port": "5060-5061",
            "protocol": "tcp",
            "source": ["10.0.0.0/8", "192.0.2.0/24"],
            "destination": ["host-web"],
            "from": ["trust"],
            "to": ["untrust"],
            "disabled": True,
            "tag": ["prod"],
            "description": "send SIP to proxy",
        }]

    def test_minimal_rule_defaults_lists_to_any(self):
        root = vsys_root(_rules('<entry name="bare"/>'))
        assert export_app_override_rules(root) == [{
            "name": "bare",
            "application": "",
            "port": "",
            "protocol": "",
            "source": ["any"],
            "destination": ["any"],
            "from": ["any"],
            "to": ["any"],
        }]

    def test_disabled_only_when_yes(self):
        root = vsys_root(_rules("""
        <entry name="off"><disabled>yes</disabled></entry>
        <entry name="on"><disabled>no</disabled></entry>
        """))
        off, on = export_app_override_rules(root)
        assert off["disabled"] is True
        assert "disabled" not in on

    def test_document_order_preserved(self):
        root = vsys_root(_rules('<entry name="z-rule"/><entry name="a-rule"/>'))
        assert [r["name"] for r in export_app_override_rules(root)] == ["z-rule", "a-rule"]

    def test_standalone_container_fallback(self):
        """Legacy shape: <application-override> directly under <vsys>."""
        root = vsys_root("""
        <application-override><rules>
          <entry name="legacy-ov">
            <from><member>any</member></from>
            <to><member>any</member></to>
            <protocol>udp</protocol>
            <port>16384-32766</port>
            <application>rtp</application>
          </entry>
        </rules></application-override>
        """)
        assert export_app_override_rules(root) == [{
            "name": "legacy-ov",
            "application": "rtp",
            "port": "16384-32766",
            "protocol": "udp",
            "source": ["any"],
            "destination": ["any"],
            "from": ["any"],
            "to": ["any"],
        }]

    def test_empty_rulebase_container_does_not_fall_back(self):
        """find_first semantics: an existing empty primary shadows the legacy site."""
        root = vsys_root("""
        <rulebase><application-override><rules/></application-override></rulebase>
        <application-override><rules>
          <entry name="legacy-ov"><protocol>tcp</protocol><port>8080</port></entry>
        </rules></application-override>
        """)
        assert export_app_override_rules(root) == []

    def test_contract_with_scm_sdk(self):
        import pytest

        pytest.importorskip("scm")
        from scm.models.security.app_override_rules import AppOverrideRuleCreateModel

        root = vsys_root(_rules("""
        <entry name="sdk-ov">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>10.0.0.0/8</member></source>
          <destination><member>any</member></destination>
          <protocol>udp</protocol>
          <port>16384-32766</port>
          <application>rtp</application>
          <description>RTP override</description>
          <disabled>yes</disabled>
          <tag><member>prod</member></tag>
        </entry>
        <entry name="tcp-ov">
          <protocol>tcp</protocol>
          <port>8080</port>
          <application>app-custom</application>
        </entry>
        """))
        for rule in export_app_override_rules(root):
            AppOverrideRuleCreateModel(folder="All", **rule)


class TestAppOverrideRulesInBuildExport:
    def test_policy_application_override_rules_present(self):
        from export.writer import build_export

        vsys = ET.fromstring(f"""
        <vsys>{_rules('''
          <entry name="sip-override">
            <from><member>trust</member></from>
            <to><member>untrust</member></to>
            <protocol>tcp</protocol>
            <port>5060-5061</port>
            <application>sip</application>
          </entry>
        ''')}</vsys>
        """)
        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys,
            None,
            None,
            "test.xml",
            "vsys1",
        )
        assert data["policy"]["application_override_rules"] == [{
            "name": "sip-override",
            "application": "sip",
            "port": "5060-5061",
            "protocol": "tcp",
            "source": ["any"],
            "destination": ["any"],
            "from": ["trust"],
            "to": ["untrust"],
        }]

    def test_policy_application_override_rules_empty_without_container(self):
        from export.writer import build_export

        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            ET.fromstring("<vsys/>"),
            None,
            None,
            "test.xml",
            "vsys1",
        )
        assert data["policy"]["application_override_rules"] == []

    def test_write_export_summary_reports_app_override_rules(self, tmp_path, capsys):
        from export.writer import build_export, write_export

        vsys = ET.fromstring(f"""
        <vsys>{_rules('''
          <entry name="sip-override">
            <protocol>tcp</protocol>
            <port>5060</port>
            <application>sip</application>
          </entry>
        ''')}</vsys>
        """)
        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys,
            None,
            None,
            "test.xml",
            "vsys1",
        )
        write_export(data, str(tmp_path / "out.json"))
        err = capsys.readouterr().err
        assert "1 app_override_rules" in err

    def test_normalize_names_rewrites_rule_name_and_references(self):
        from export.writer import build_export

        vsys = ET.fromstring(f"""
        <vsys>
          <address><entry name="web-srv_"><ip-netmask>10.0.0.5/32</ip-netmask></entry></address>
          <tag><entry name="prod_"/></tag>
          <application><entry name="custom-app_"><category>business-systems</category></entry></application>
          {_rules('''
            <entry name="ov-rule_">
              <from><member>trust</member></from>
              <to><member>untrust</member></to>
              <source><member>web-srv_</member></source>
              <destination><member>any</member></destination>
              <protocol>tcp</protocol>
              <port>8443</port>
              <application>custom-app_</application>
              <tag><member>prod_</member></tag>
            </entry>
          ''')}
        </vsys>
        """)
        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys,
            None,
            None,
            "test.xml",
            "vsys1",
            normalize_names=True,
        )
        assert data["policy"]["application_override_rules"] == [{
            "name": "ov-rule",
            "application": "custom-app",
            "port": "8443",
            "protocol": "tcp",
            "source": ["web-srv"],
            "destination": ["any"],
            "from": ["trust"],
            "to": ["untrust"],
            "tag": ["prod"],
        }]


class TestAppOverrideExportViewerParity:
    def test_canonical_sample_export_matches_viewer_rows(self):
        """The canonical sample (tests/sample_config.py) exports the same rules
        the viewer shows — name-for-name and field-for-field."""
        from parsers._data import get_app_override_rules
        from viewer_harness import sample_roots

        vsys, _shared, _network = sample_roots()
        rows = get_app_override_rules(vsys)
        exported = export_app_override_rules(vsys)
        assert [r["name"] for r in exported] == [row[1] for row in rows] == [
            "app-ov-1", "app-ov-off",
        ]
        assert exported[0] == {
            "name": "app-ov-1",
            "application": "app-custom",
            "port": "8080",
            "protocol": "tcp",
            "source": ["any"],
            "destination": ["host-web"],
            "from": ["trust"],
            "to": ["untrust"],
        }
        assert exported[1]["disabled"] is True
        assert exported[1]["protocol"] == "udp"
