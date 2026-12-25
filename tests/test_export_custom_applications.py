"""Field-asserting tests for export_custom_applications() — issue #92 backfill.

Shared-scope merge coverage added for #121: vsys + shared via iter_entries,
the #107 convention (same-name entries in both scopes are BOTH kept).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import _APPLICATION_CHARACTERISTICS, export_custom_applications
from export.writer import build_export
from export_fixtures import shared_root, vsys_root
from tests.sample_config import SAMPLE_CONFIG_XML
from viewer_harness import sample_roots

CHARACTERISTIC_BOOLEANS = {
    "evasive",
    "pervasive",
    "excessive_bandwidth_use",
    "used_by_malware",
    "transfers_files",
    "has_known_vulnerabilities",
    "tunnels_other_apps",
    "prone_to_misuse",
    "no_certifications",
}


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


class TestExportCustomApplicationCharacteristics:
    """#172: <characteristic><member> tokens map to SCM booleans."""

    def test_single_characteristic(self):
        root = vsys_root("""
        <application>
          <entry name="evasive-app">
            <characteristic><member>evasive</member></characteristic>
          </entry>
        </application>""")
        assert export_custom_applications(root) == [{
            "name": "evasive-app",
            "category": "business-systems",
            "subcategory": "other",
            "technology": "client-server",
            "risk": 1,
            "evasive": True,
        }]

    def test_evasive_filter_spelling_also_accepted(self):
        """The filter vocabulary spells it 'evades'; both spellings map to evasive."""
        root = vsys_root(
            '<application><entry name="evades-app">'
            '<characteristic><member>evades</member></characteristic>'
            '</entry></application>')
        assert export_custom_applications(root)[0]["evasive"] is True

    def test_no_characteristic_or_empty_characteristic_emits_no_booleans(self):
        root = vsys_root("""
        <application>
          <entry name="no-char"/>
          <entry name="empty-char"><characteristic/></entry>
        </application>""")
        for app in export_custom_applications(root):
            assert not (CHARACTERISTIC_BOOLEANS & app.keys()), app

    def test_all_nine_characteristics_mapped(self):
        assert set(_APPLICATION_CHARACTERISTICS.values()) == CHARACTERISTIC_BOOLEANS
        members = "".join(
            f"<member>{tok}</member>" for tok in _APPLICATION_CHARACTERISTICS
            if tok != "evades"
        )
        root = vsys_root(
            f'<application><entry name="all-char">'
            f'<characteristic>{members}</characteristic>'
            f'</entry></application>')
        app = export_custom_applications(root)[0]
        assert {k for k in app if k in CHARACTERISTIC_BOOLEANS} == CHARACTERISTIC_BOOLEANS
        assert all(app[field] is True for field in CHARACTERISTIC_BOOLEANS)

    def test_multiple_characteristics_subset(self):
        root = vsys_root("""
        <application>
          <entry name="multi-char">
            <characteristic>
              <member>used-by-malware</member>
              <member>transfers-files</member>
              <member>no-certifications</member>
            </characteristic>
          </entry>
        </application>""")
        app = export_custom_applications(root)[0]
        assert app["used_by_malware"] is True
        assert app["transfers_files"] is True
        assert app["no_certifications"] is True
        assert "evasive" not in app

    def test_unknown_token_yields_warning_note(self):
        root = vsys_root(
            '<application><entry name="weird-app">'
            '<characteristic>'
            '<member>evasive</member>'
            '<member>made-up-token</member>'
            '</characteristic>'
            '</entry></application>')
        app = export_custom_applications(root)[0]
        assert app["evasive"] is True
        assert "made-up-token" not in app
        notes = app["_migration_notes"]
        assert len(notes) == 1
        assert "made-up-token" in notes[0]
        assert "no SCM representation" in notes[0]

    def test_characteristics_exported_for_shared_scope(self):
        shared = shared_root(
            '<application><entry name="s-app">'
            '<characteristic><member>pervasive</member></characteristic>'
            '</entry></application>')
        assert export_custom_applications(None, shared)[0]["pervasive"] is True

        vsys = vsys_root(
            '<application><entry name="dup">'
            '<characteristic><member>evasive</member></characteristic>'
            '</entry></application>')
        shared = shared_root(
            '<application><entry name="dup">'
            '<characteristic><member>pervasive</member></characteristic>'
            '</entry></application>')
        out = export_custom_applications(vsys, shared)
        assert [a["name"] for a in out] == ["dup", "dup"]
        assert "evasive" in out[0] and "pervasive" not in out[0]
        assert "pervasive" in out[1] and "evasive" not in out[1]


def _sample_export() -> dict:
    vsys, shared, network = sample_roots()
    return build_export(
        ET.fromstring(SAMPLE_CONFIG_XML), vsys, shared, network,
        "sample.xml", "vsys1",
    )


def test_sample_config_app_custom_exports_characteristics():
    """#172 AC: canonical sample app-custom exports its characteristic booleans."""
    apps = {a["name"]: a for a in _sample_export()["objects"]["custom_applications"]}
    assert apps["app-custom"]["evasive"] is True
    assert apps["app-custom"]["used_by_malware"] is True
    assert not (CHARACTERISTIC_BOOLEANS & apps["app-shared"].keys())
    assert (CHARACTERISTIC_BOOLEANS & apps["app-custom"].keys()) == {
        "evasive", "used_by_malware",
    }


def test_unknown_characteristic_warning_surfaces_in_build_export():
    """#172 AC: build_export carries the warning naming app + token."""
    root = ET.fromstring(
        "<config version='11.1.0'><devices><entry name='localhost.localdomain'>"
        "<deviceconfig/></entry></devices></config>"
    )
    vsys = vsys_root(
        '<application><entry name="odd-app">'
        '<characteristic><member>bogus-token</member></characteristic>'
        '</entry></application>')
    data = build_export(root, vsys, None, None, "odd.xml", "vsys1")
    warnings = [
        w for w in data["migration_warnings"]
        if w["object_path"] == "objects/custom_applications/odd-app"
    ]
    assert len(warnings) == 1
    assert warnings[0]["severity"] == "warn"
    assert "bogus-token" in warnings[0]["message"]


def test_exported_custom_applications_validate_against_scm_sdk():
    """#172 AC: exported dicts (with characteristic booleans) validate against
    pan-scm-sdk 0.14.0 ApplicationCreateModel (extra='forbid')."""
    import pytest

    pytest.importorskip("scm")
    from scm.models.objects.application import ApplicationCreateModel

    exported = _sample_export()["objects"]["custom_applications"]
    assert any(a.get("evasive") for a in exported)
    for app in exported:
        ApplicationCreateModel(folder="vsys1", **app)
