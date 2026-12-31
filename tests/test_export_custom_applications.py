"""Field-asserting tests for export_custom_applications() — issue #92 backfill.

Shared-scope merge coverage added for #121: vsys + shared via iter_entries,
the #107 convention (same-name entries in both scopes are BOTH kept).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from export.objects import (
    APPLICATION_CHARACTERISTIC_FIELDS,
    APPLICATION_FILTER_CHARACTERISTIC_MAP,
    export_custom_applications,
)
from export.writer import build_export
from export_fixtures import shared_root, vsys_root
from tests.sample_config import SAMPLE_CONFIG_XML
from viewer_harness import sample_roots

ALL_CHARACTERISTIC_FIELDS = frozenset({
    "evasive",
    "pervasive",
    "excessive_bandwidth_use",
    "used_by_malware",
    "transfers_files",
    "has_known_vulnerabilities",
    "tunnels_other_apps",
    "prone_to_misuse",
    "no_certifications",
})


class TestExportCustomApplications:
    def test_none_root(self):
        assert export_custom_applications(None) == []

    def test_missing_container(self):
        assert export_custom_applications(vsys_root("<application-filter/>")) == []

    def test_full_application(self):
        root = vsys_root("""
        <application>
          <entry name="corp-erp">
            <category>business-systems</category>
            <subcategory>erp</subcategory>
            <technology>client-server</technology>
            <risk>5</risk>
            <description>internal ERP</description>
          </entry>
        </application>""")
        assert export_custom_applications(root) == [{
            "name": "corp-erp",
            "category": "business-systems",
            "subcategory": "erp",
            "technology": "client-server",
            "risk": 5,
            "description": "internal ERP",
        }]

    def test_defaults_for_bare_entry(self):
        root = vsys_root('<application><entry name="bare"/></application>')
        assert export_custom_applications(root) == [{
            "name": "bare",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
        }]

    def test_invalid_risk_falls_back_to_one(self):
        root = vsys_root('<application><entry name="bad-risk"><risk>high</risk></entry></application>')
        assert export_custom_applications(root)[0]["risk"] == 1

    def test_sorted_case_insensitive(self):
        root = vsys_root('<application><entry name="Z-app"/><entry name="a-app"/></application>')
        assert [a["name"] for a in export_custom_applications(root)] == ["a-app", "Z-app"]

    def test_both_roots_none(self):
        assert export_custom_applications(None, None) == []

    def test_shared_only(self):
        shared = shared_root('<application><entry name="s-app"><risk>3</risk></entry></application>')
        assert export_custom_applications(None, shared) == [{
            "name": "s-app",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 3,
        }]

    def test_vsys_and_shared_merged_sorted(self):
        vsys = vsys_root('<application><entry name="Z-app"/></application>')
        shared = shared_root('<application><entry name="a-app"/></application>')
        assert [a["name"] for a in export_custom_applications(vsys, shared)] == ["a-app", "Z-app"]

    def test_same_name_both_scopes_kept_twice(self):
        """#107 convention: no dedupe — one entry per scope, vsys first."""
        vsys = vsys_root('<application><entry name="dup"><risk>2</risk></entry></application>')
        shared = shared_root('<application><entry name="dup"><risk>5</risk></entry></application>')
        out = export_custom_applications(vsys, shared)
        assert [a["name"] for a in out] == ["dup", "dup"]
        assert [a["risk"] for a in out] == [2, 5]

    def test_explicit_characteristic_table_covers_all_nine_scm_fields(self):
        assert set(APPLICATION_CHARACTERISTIC_FIELDS.values()) == ALL_CHARACTERISTIC_FIELDS

    def test_characteristic_table_matches_filter_aliases_for_shared_fields(self):
        shared_filter_tokens = {
            token: field
            for token, field in APPLICATION_FILTER_CHARACTERISTIC_MAP.items()
            if field != "is_saas"
        }
        for token, field in shared_filter_tokens.items():
            assert APPLICATION_CHARACTERISTIC_FIELDS.get(token) == field
        assert "is-saas" not in APPLICATION_CHARACTERISTIC_FIELDS
        assert APPLICATION_CHARACTERISTIC_FIELDS["no-certifications"] == "no_certifications"

    def test_single_characteristic(self):
        root = vsys_root("""
        <application>
          <entry name="app-evasive">
            <characteristic>
              <member>evasive</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        out = export_custom_applications(root, warnings=warns)
        assert out == [{
            "name": "app-evasive",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "evasive": True,
        }]
        absent = ALL_CHARACTERISTIC_FIELDS - {"evasive"}
        assert absent.isdisjoint(out[0].keys())
        assert warns == []

    def test_multiple_characteristics(self):
        root = vsys_root("""
        <application>
          <entry name="app-custom">
            <category>business-systems</category>
            <subcategory>general-business</subcategory>
            <technology>client-server</technology>
            <risk>4</risk>
            <characteristic>
              <member>evasive</member>
              <member>used-by-malware</member>
              <member>tunnels-other-apps</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        out = export_custom_applications(root, warnings=warns)
        assert out == [{
            "name": "app-custom",
            "category": "business-systems",
            "subcategory": "general-business",
            "technology": "client-server",
            "risk": 4,
            "evasive": True,
            "used_by_malware": True,
            "tunnels_other_apps": True,
        }]
        absent = ALL_CHARACTERISTIC_FIELDS - {
            "evasive", "used_by_malware", "tunnels_other_apps",
        }
        assert absent.isdisjoint(out[0].keys())
        assert warns == []

    def test_all_nine_characteristics(self):
        root = vsys_root("""
        <application>
          <entry name="app-all-chars">
            <characteristic>
              <member>evasive</member>
              <member>pervasive</member>
              <member>excessive-bandwidth-use</member>
              <member>used-by-malware</member>
              <member>transfers-files</member>
              <member>has-known-vulnerabilities</member>
              <member>tunnels-other-apps</member>
              <member>prone-to-misuse</member>
              <member>no-certifications</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        app = export_custom_applications(root, warnings=warns)[0]
        for field in ALL_CHARACTERISTIC_FIELDS:
            assert app[field] is True
        assert warns == []

    def test_evades_spelling_variant_maps_to_evasive(self):
        root = vsys_root("""
        <application>
          <entry name="app-evades">
            <characteristic><member>evades</member></characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        app = export_custom_applications(root, warnings=warns)[0]
        assert app["evasive"] is True
        assert "evades" not in app
        assert warns == []

    def test_panos_characteristic_aliases(self):
        root = vsys_root("""
        <application>
          <entry name="app-appid-aliases">
            <characteristic>
              <member>evasive-behavior</member>
              <member>pervasive-use</member>
              <member>consume-big-bandwidth</member>
              <member>able-to-transfer-file</member>
              <member>has-known-vulnerability</member>
              <member>tunnel-other-application</member>
            </characteristic>
          </entry>
          <entry name="app-short-aliases">
            <characteristic>
              <member>evades</member>
              <member>excessive-bandwidth</member>
              <member>tunnels-other-applications</member>
            </characteristic>
          </entry>
          <entry name="app-mixed-case">
            <characteristic>
              <member>Evasive-Behavior</member>
              <member>Consume-Big-Bandwidth</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        by_name = {
            a["name"]: a
            for a in export_custom_applications(root, warnings=warns)
        }
        assert by_name["app-appid-aliases"] == {
            "name": "app-appid-aliases",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "evasive": True,
            "pervasive": True,
            "excessive_bandwidth_use": True,
            "transfers_files": True,
            "has_known_vulnerabilities": True,
            "tunnels_other_apps": True,
        }
        assert by_name["app-short-aliases"] == {
            "name": "app-short-aliases",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "evasive": True,
            "excessive_bandwidth_use": True,
            "tunnels_other_apps": True,
        }
        assert by_name["app-mixed-case"] == {
            "name": "app-mixed-case",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "evasive": True,
            "excessive_bandwidth_use": True,
        }
        assert warns == []

    def test_filter_only_is_saas_warns_and_is_omitted(self):
        """ApplicationCreateModel has no is_saas field; must warn and omit."""
        root = vsys_root("""
        <application>
          <entry name="app-saas">
            <characteristic>
              <member>is-saas</member>
              <member>no-certifications</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        apps = export_custom_applications(root, warnings=warns)
        assert apps == [{
            "name": "app-saas",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "no_certifications": True,
        }]
        assert "is_saas" not in apps[0]
        assert len(warns) == 1
        assert warns[0]["object_path"] == "objects/custom_applications/app-saas"
        assert "app-saas" in warns[0]["message"]
        assert "is-saas" in warns[0]["message"]

    def test_no_characteristic_or_empty_emits_no_boolean_keys(self):
        root = vsys_root("""
        <application>
          <entry name="app-none"/>
          <entry name="app-empty"><characteristic/></entry>
          <entry name="app-blank-member"><characteristic><member>  </member></characteristic></entry>
        </application>""")
        warns: list[dict] = []
        apps = export_custom_applications(root, warnings=warns)
        for app in apps:
            assert ALL_CHARACTERISTIC_FIELDS.isdisjoint(app.keys())
        assert warns == []

    def test_unknown_characteristic_emits_migration_warning(self):
        root = vsys_root("""
        <application>
          <entry name="app-mystery">
            <characteristic>
              <member>evasive</member>
              <member>quantum-teleports</member>
              <member>quantum-teleports</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        apps = export_custom_applications(root, warnings=warns)
        assert apps == [{
            "name": "app-mystery",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "evasive": True,
        }]
        assert len(warns) == 1
        w = warns[0]
        assert w["severity"] == "warn"
        assert w["object_path"] == "objects/custom_applications/app-mystery"
        assert "app-mystery" in w["message"]
        assert "quantum-teleports" in w["message"]

    def test_build_export_surfaces_unknown_characteristic_warnings_both_scopes(self):
        vsys = vsys_root("""
        <application>
          <entry name="z-vsys-app">
            <characteristic><member>bogus-vsys-token</member></characteristic>
          </entry>
        </application>""")
        shared = shared_root("""
        <application>
          <entry name="a-shared-app">
            <characteristic>
              <member>pervasive</member>
              <member>bogus-shared-token</member>
            </characteristic>
          </entry>
        </application>""")
        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys, shared, None, "chars.xml", "vsys1",
        )
        apps = {a["name"]: a for a in data["objects"]["custom_applications"]}
        assert apps["a-shared-app"]["pervasive"] is True
        assert ALL_CHARACTERISTIC_FIELDS.isdisjoint(apps["z-vsys-app"].keys())

        char_warns = [
            w for w in data["migration_warnings"]
            if w["object_path"].startswith("objects/custom_applications/")
        ]
        assert [w["object_path"] for w in char_warns] == [
            "objects/custom_applications/a-shared-app",
            "objects/custom_applications/z-vsys-app",
        ]
        assert all(w["severity"] == "warn" for w in char_warns)
        assert "a-shared-app" in char_warns[0]["message"]
        assert "bogus-shared-token" in char_warns[0]["message"]
        assert "z-vsys-app" in char_warns[1]["message"]
        assert "bogus-vsys-token" in char_warns[1]["message"]

    def test_characteristics_vsys_and_shared_no_dedupe(self):
        vsys = vsys_root("""
        <application>
          <entry name="dup">
            <characteristic><member>evasive</member></characteristic>
          </entry>
        </application>""")
        shared = shared_root("""
        <application>
          <entry name="dup">
            <characteristic><member>pervasive</member></characteristic>
          </entry>
        </application>""")
        out = export_custom_applications(vsys, shared)
        assert [a["name"] for a in out] == ["dup", "dup"]
        assert out[0].get("evasive") is True
        assert "pervasive" not in out[0]
        assert out[1].get("pervasive") is True
        assert "evasive" not in out[1]

    def test_sample_config_custom_application_characteristics(self):
        vsys, shared, network = sample_roots()
        data = build_export(
            ET.fromstring(SAMPLE_CONFIG_XML), vsys, shared, network,
            "sample.xml", "vsys1",
        )
        by_name = {a["name"]: a for a in data["objects"]["custom_applications"]}
        app_custom = by_name["app-custom"]
        assert app_custom["evasive"] is True
        assert app_custom["used_by_malware"] is True
        assert (ALL_CHARACTERISTIC_FIELDS - {"evasive", "used_by_malware"}).isdisjoint(
            app_custom.keys()
        )
        # Shared app has no <characteristic> -> no boolean keys
        assert ALL_CHARACTERISTIC_FIELDS.isdisjoint(by_name["app-shared"].keys())
        # No unrecognized characteristic warnings in the canonical sample
        assert [
            w for w in data["migration_warnings"]
            if w["object_path"].startswith("objects/custom_applications/")
        ] == []

    def test_contract_with_scm_sdk(self):
        pytest.importorskip("scm")
        from scm.models.objects.application import ApplicationCreateModel

        assert set(APPLICATION_CHARACTERISTIC_FIELDS.values()) <= set(
            ApplicationCreateModel.model_fields
        )

        vsys = vsys_root("""
        <application>
          <entry name="app-bare"/>
          <entry name="app-all">
            <category>business-systems</category>
            <subcategory>general-business</subcategory>
            <technology>client-server</technology>
            <risk>4</risk>
            <description>all nine booleans</description>
            <characteristic>
              <member>evasive</member>
              <member>pervasive</member>
              <member>excessive-bandwidth-use</member>
              <member>used-by-malware</member>
              <member>transfers-files</member>
              <member>has-known-vulnerabilities</member>
              <member>tunnels-other-apps</member>
              <member>prone-to-misuse</member>
              <member>no-certifications</member>
            </characteristic>
          </entry>
          <entry name="app-variant-and-unknown">
            <characteristic>
              <member>evades</member>
              <member>consume-big-bandwidth</member>
              <member>able-to-transfer-file</member>
              <member>has-known-vulnerability</member>
              <member>tunnel-other-application</member>
              <member>pervasive-use</member>
              <member>not-a-real-characteristic</member>
            </characteristic>
          </entry>
        </application>""")
        warns: list[dict] = []
        apps = export_custom_applications(vsys, warnings=warns)
        assert len(apps) == 3
        assert len(warns) == 1
        for app in apps:
            model = ApplicationCreateModel(folder="All", **app)
            assert model.name == app["name"]

        # Also validate the canonical sample's custom applications against the SDK
        s_vsys, s_shared, s_net = sample_roots()
        sample_data = build_export(
            ET.fromstring(SAMPLE_CONFIG_XML), s_vsys, s_shared, s_net,
            "sample.xml", "vsys1",
        )
        for app in sample_data["objects"]["custom_applications"]:
            model = ApplicationCreateModel(folder="All", **app)
            assert model.name == app["name"]


class TestExportCustomApplicationsDefaultPorts:
    """<default><port><member> text must reach the export as ``ports``.

    The viewer already renders the same element (parsers/applications.py
    ``_extract_default_ports``) and SCM models it directly
    (``ApplicationCreateModel.ports: List[str] | None`` at pan-scm-sdk
    0.14.0) — before this fix the exporter dropped it silently.
    ``default/ident-by-ip-protocol/ip-protocol/member`` has no matching
    field in the pinned SDK, so it stays out of scope (no key emitted).
    """

    def test_default_ports_exported_in_xml_order(self):
        root = vsys_root("""
        <application>
          <entry name="multi-port">
            <default>
              <port><member>tcp/8443</member></port>
              <port><member>udp/53</member></port>
              <port><member>tcp/443</member></port>
            </default>
          </entry>
        </application>""")
        assert export_custom_applications(root)[0]["ports"] == [
            "tcp/8443", "udp/53", "tcp/443"]

    def test_no_default_block_omits_ports(self):
        root = vsys_root('<application><entry name="bare"/></application>')
        assert "ports" not in export_custom_applications(root)[0]

    def test_default_with_ident_only_omits_ports(self):
        """ident-by-ip-protocol has no SCM field — must not leak into ports."""
        root = vsys_root("""
        <application>
          <entry name="ident-only">
            <default>
              <ident-by-ip-protocol>
                <ip-protocol><member>6</member></ip-protocol>
              </ident-by-ip-protocol>
            </default>
          </entry>
        </application>""")
        assert "ports" not in export_custom_applications(root)[0]

    def test_shared_scope_default_ports(self):
        shared = shared_root(
            '<application><entry name="s-app"><default>'
            '<port><member>tcp/9996</member></port>'
            '</default></entry></application>')
        assert export_custom_applications(None, shared)[0]["ports"] == ["tcp/9996"]

    def test_sample_config_app_custom_exports_ports(self):
        """Canonical fixture: app-custom's <default> exports ports verbatim."""
        vsys, shared, _ = sample_roots()
        apps = {a["name"]: a for a in export_custom_applications(vsys, shared)}
        assert apps["app-custom"]["ports"] == ["tcp/8443"]

    def test_contract_with_scm_sdk(self):
        pytest.importorskip("scm")
        from scm.models.objects.application import ApplicationCreateModel

        vsys, shared, _ = sample_roots()
        for app in export_custom_applications(vsys, shared):
            # folder/snippet are migration-time concerns scm-mcp supplies;
            # the export itself carries object content only (suite convention).
            ApplicationCreateModel(folder="All", **app)
            # No fields beyond the model's (acceptance: validates cleanly).
            assert set(app) <= set(ApplicationCreateModel.model_fields)
