"""Field-asserting tests for export_application_filters() — issue #92 backfill.

Shared-scope merge coverage added for #121: vsys + shared via iter_entries,
the #107 convention (same-name entries in both scopes are BOTH kept).

Characteristic handling added for #168: PAN-OS <characteristic><member> tokens
map to the 9 SCM boolean fields; unknown tokens surface as migration warnings.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_application_filters
from export.writer import build_export
from export_fixtures import shared_root, vsys_root
from tests.sample_config import SAMPLE_CONFIG_XML
from viewer_harness import sample_roots

CHARACTERISTIC_BOOLEAN_FIELDS = {
    "evasive",
    "pervasive",
    "excessive_bandwidth_use",
    "used_by_malware",
    "transfers_files",
    "has_known_vulnerabilities",
    "tunnels_other_apps",
    "prone_to_misuse",
    "is_saas",
}


def _sample_export() -> dict:
    vsys, shared, network = sample_roots()
    return build_export(
        ET.fromstring(SAMPLE_CONFIG_XML), vsys, shared, network,
        "sample.xml", "vsys1",
    )


class TestExportApplicationFilters:
    def test_none_root(self):
        assert export_application_filters(None) == []

    def test_missing_container(self):
        assert export_application_filters(vsys_root("<application/>")) == []

    def test_full_filter(self):
        root = vsys_root("""
        <application-filter>
          <entry name="risky-business">
            <category><member>business-systems</member><member>networking</member></category>
            <subcategory><member>erp</member></subcategory>
            <technology><member>client-server</member></technology>
            <risk><member>4</member><member>5</member></risk>
            <new-appid>yes</new-appid>
            <exclude><member>corp-erp</member></exclude>
          </entry>
        </application-filter>""")
        assert export_application_filters(root) == [{
            "name": "risky-business",
            "category": ["business-systems", "networking"],
            "subcategory": ["erp"],
            "technology": ["client-server"],
            "risk": [4, 5],
            "new_appid": True,
            "exclude": ["corp-erp"],
        }]

    def test_invalid_risk_members_skipped(self):
        root = vsys_root("""
        <application-filter>
          <entry name="mixed-risk"><risk><member>3</member><member>high</member><member>5</member></risk></entry>
        </application-filter>""")
        assert export_application_filters(root) == [{"name": "mixed-risk", "risk": [3, 5]}]

    def test_bare_entry_and_new_appid_no(self):
        root = vsys_root("""
        <application-filter>
          <entry name="bare"/>
          <entry name="old-appid"><new-appid>no</new-appid></entry>
        </application-filter>""")
        assert export_application_filters(root) == [
            {"name": "bare"},
            {"name": "old-appid"},
        ]

    def test_all_invalid_risks_omits_key(self):
        root = vsys_root("""
        <application-filter>
          <entry name="no-valid-risk"><risk><member>high</member></risk></entry>
        </application-filter>""")
        assert export_application_filters(root) == [{"name": "no-valid-risk"}]

    def test_sorted_case_insensitive(self):
        root = vsys_root('<application-filter><entry name="Z-filter"/><entry name="a-filter"/></application-filter>')
        assert [f["name"] for f in export_application_filters(root)] == ["a-filter", "Z-filter"]

    def test_both_roots_none(self):
        assert export_application_filters(None, None) == []

    def test_shared_only(self):
        shared = shared_root(
            '<application-filter><entry name="s-filter">'
            '<category><member>networking</member></category>'
            '</entry></application-filter>')
        assert export_application_filters(None, shared) == [
            {"name": "s-filter", "category": ["networking"]},
        ]

    def test_vsys_and_shared_merged_sorted(self):
        vsys = vsys_root('<application-filter><entry name="Z-filter"/></application-filter>')
        shared = shared_root('<application-filter><entry name="a-filter"/></application-filter>')
        assert [f["name"] for f in export_application_filters(vsys, shared)] == ["a-filter", "Z-filter"]

    def test_same_name_both_scopes_kept_twice(self):
        """#107 convention: no dedupe — one entry per scope, vsys first."""
        vsys = vsys_root(
            '<application-filter><entry name="dup">'
            '<category><member>networking</member></category>'
            '</entry></application-filter>')
        shared = shared_root(
            '<application-filter><entry name="dup">'
            '<category><member>business-systems</member></category>'
            '</entry></application-filter>')
        out = export_application_filters(vsys, shared)
        assert [f["name"] for f in out] == ["dup", "dup"]
        assert [f["category"] for f in out] == [["networking"], ["business-systems"]]

    def test_single_characteristic_maps_to_scm_boolean_field(self):
        root = vsys_root("""
        <application-filter>
          <entry name="evasive-apps">
            <characteristic><member>evades</member></characteristic>
          </entry>
        </application-filter>""")
        assert export_application_filters(root) == [
            {"name": "evasive-apps", "evasive": True},
        ]

    def test_several_characteristics_map_to_scm_boolean_fields(self):
        root = vsys_root("""
        <application-filter>
          <entry name="multi">
            <characteristic>
              <member>evades</member>
              <member>used-by-malware</member>
              <member>is-saas</member>
            </characteristic>
          </entry>
        </application-filter>""")
        assert export_application_filters(root) == [{
            "name": "multi",
            "evasive": True,
            "used_by_malware": True,
            "is_saas": True,
        }]

    def test_all_nine_characteristic_tokens_map(self):
        root = vsys_root("""
        <application-filter>
          <entry name="everything">
            <characteristic>
              <member>evades</member>
              <member>used-by-malware</member>
              <member>excessive-bandwidth-use</member>
              <member>transfers-files</member>
              <member>has-known-vulnerabilities</member>
              <member>tunnels-other-apps</member>
              <member>prone-to-misuse</member>
              <member>pervasive</member>
              <member>is-saas</member>
            </characteristic>
          </entry>
        </application-filter>""")
        assert export_application_filters(root) == [{
            "name": "everything",
            "evasive": True,
            "used_by_malware": True,
            "excessive_bandwidth_use": True,
            "transfers_files": True,
            "has_known_vulnerabilities": True,
            "tunnels_other_apps": True,
            "prone_to_misuse": True,
            "pervasive": True,
            "is_saas": True,
        }]

    def test_no_characteristic_emits_no_boolean_keys(self):
        root = vsys_root("""
        <application-filter>
          <entry name="plain"><category><member>networking</member></category></entry>
        </application-filter>""")
        filter_dict = export_application_filters(root)[0]
        assert CHARACTERISTIC_BOOLEAN_FIELDS.isdisjoint(filter_dict)

    def test_unknown_characteristic_token_warns_and_emits_no_field(self):
        """no-certifications has no ApplicationFiltersBaseModel field (#168)."""
        root = vsys_root("""
        <application-filter>
          <entry name="certs">
            <characteristic>
              <member>evades</member>
              <member>no-certifications</member>
            </characteristic>
          </entry>
        </application-filter>""")
        filter_dict = export_application_filters(root)[0]
        assert filter_dict["evasive"] is True
        assert "no_certifications" not in filter_dict
        assert "no-certifications" in filter_dict["_migration_notes"][0]

    def test_sample_filter_characteristics_exported(self):
        data = _sample_export()
        risky = next(
            f for f in data["objects"]["application_filters"]
            if f["name"] == "app-filter-risky"
        )
        assert risky["evasive"] is True
        assert risky["used_by_malware"] is True

    def test_unknown_token_reaches_build_export_migration_warnings(self):
        vsys = vsys_root("""
        <application-filter>
          <entry name="unsupported-char">
            <characteristic><member>no-certifications</member></characteristic>
          </entry>
        </application-filter>""")
        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys, shared_root(""), None, "fixture.xml", "vsys1",
        )
        exported = data["objects"]["application_filters"][0]
        assert "no_certifications" not in exported
        warnings = [
            w for w in data["migration_warnings"]
            if w["object_path"] == "objects/application_filters/unsupported-char"
        ]
        assert len(warnings) == 1
        assert "no-certifications" in warnings[0]["message"]
        assert warnings[0]["severity"] == "warn"

    def test_exported_filters_validate_against_scm_sdk(self):
        import pytest

        pytest.importorskip("scm")
        from scm.models.objects.application_filters import ApplicationFiltersCreateModel

        vsys = vsys_root("""
        <application-filter>
          <entry name="sdk-filter">
            <category><member>business-systems</member></category>
            <subcategory><member>general-business</member></subcategory>
            <technology><member>client-server</member></technology>
            <risk><member>4</member><member>5</member></risk>
            <new-appid>yes</new-appid>
            <exclude><member>corp-erp</member></exclude>
            <characteristic>
              <member>evades</member>
              <member>used-by-malware</member>
              <member>pervasive</member>
              <member>is-saas</member>
              <member>no-certifications</member>
            </characteristic>
          </entry>
        </application-filter>""")
        for f in export_application_filters(vsys):
            payload = {k: v for k, v in f.items() if k != "_migration_notes"}
            ApplicationFiltersCreateModel(folder="All", **payload)
        for f in _sample_export()["objects"]["application_filters"]:
            payload = {k: v for k, v in f.items() if k != "_migration_notes"}
            ApplicationFiltersCreateModel(folder="All", **payload)
