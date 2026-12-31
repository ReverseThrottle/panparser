"""Field-asserting tests for export_application_filters() — issue #92 backfill.

Shared-scope merge coverage added for #121: vsys + shared via iter_entries,
the #107 convention (same-name entries in both scopes are BOTH kept).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from export.objects import export_application_filters
from export.writer import build_export
from export_fixtures import shared_root, vsys_root
from tests.sample_config import SAMPLE_CONFIG_XML
from viewer_harness import sample_roots

CHARACTERISTIC_BOOL_FIELDS = (
    "evasive",
    "pervasive",
    "excessive_bandwidth_use",
    "used_by_malware",
    "transfers_files",
    "has_known_vulnerabilities",
    "tunnels_other_apps",
    "prone_to_misuse",
    "is_saas",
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

    def test_single_characteristic(self):
        root = vsys_root("""
        <application-filter>
          <entry name="evasive-only">
            <characteristic><member>evades</member></characteristic>
          </entry>
        </application-filter>""")
        warns: list[dict] = []
        out = export_application_filters(root, warnings=warns)
        assert out == [{"name": "evasive-only", "evasive": True}]
        assert out[0]["evasive"] is True
        for field in CHARACTERISTIC_BOOL_FIELDS:
            if field != "evasive":
                assert field not in out[0]
        assert warns == []

    def test_several_characteristics(self):
        root = vsys_root("""
        <application-filter>
          <entry name="risky-combo">
            <category><member>business-systems</member></category>
            <subcategory><member>general-business</member></subcategory>
            <technology><member>client-server</member></technology>
            <risk><member>4</member><member>5</member></risk>
            <characteristic>
              <member>evades</member>
              <member>used-by-malware</member>
              <member>tunnels-other-apps</member>
            </characteristic>
          </entry>
        </application-filter>""")
        warns: list[dict] = []
        out = export_application_filters(root, warnings=warns)
        assert out == [{
            "name": "risky-combo",
            "category": ["business-systems"],
            "subcategory": ["general-business"],
            "technology": ["client-server"],
            "risk": [4, 5],
            "evasive": True,
            "used_by_malware": True,
            "tunnels_other_apps": True,
        }]
        assert out[0]["evasive"] is True
        assert out[0]["used_by_malware"] is True
        assert out[0]["tunnels_other_apps"] is True
        for field in CHARACTERISTIC_BOOL_FIELDS:
            if field not in ("evasive", "used_by_malware", "tunnels_other_apps"):
                assert field not in out[0]
        assert warns == []

    def test_all_canonical_characteristics(self):
        root = vsys_root("""
        <application-filter>
          <entry name="all-chars">
            <characteristic>
              <member>evasive</member>
              <member>pervasive</member>
              <member>excessive-bandwidth-use</member>
              <member>used-by-malware</member>
              <member>transfers-files</member>
              <member>has-known-vulnerabilities</member>
              <member>tunnels-other-apps</member>
              <member>prone-to-misuse</member>
              <member>is-saas</member>
            </characteristic>
          </entry>
        </application-filter>""")
        warns: list[dict] = []
        out = export_application_filters(root, warnings=warns)
        assert len(out) == 1
        for field in CHARACTERISTIC_BOOL_FIELDS:
            assert out[0][field] is True
        assert warns == []

    def test_panos_characteristic_aliases(self):
        root = vsys_root("""
        <application-filter>
          <entry name="alias-chars">
            <characteristic>
              <member>evasive-behavior</member>
              <member>pervasive-use</member>
              <member>consume-big-bandwidth</member>
              <member>able-to-transfer-file</member>
              <member>has-known-vulnerability</member>
              <member>tunnel-other-application</member>
            </characteristic>
          </entry>
          <entry name="short-aliases">
            <characteristic>
              <member>evades</member>
              <member>excessive-bandwidth</member>
              <member>tunnels-other-applications</member>
            </characteristic>
          </entry>
        </application-filter>""")
        warns: list[dict] = []
        out = export_application_filters(root, warnings=warns)
        by_name = {f["name"]: f for f in out}
        assert by_name["alias-chars"] == {
            "name": "alias-chars",
            "evasive": True,
            "pervasive": True,
            "excessive_bandwidth_use": True,
            "transfers_files": True,
            "has_known_vulnerabilities": True,
            "tunnels_other_apps": True,
        }
        assert by_name["short-aliases"] == {
            "name": "short-aliases",
            "evasive": True,
            "excessive_bandwidth_use": True,
            "tunnels_other_apps": True,
        }
        assert warns == []

    def test_no_characteristic_emits_no_boolean_keys(self):
        root = vsys_root("""
        <application-filter>
          <entry name="no-char">
            <category><member>networking</member></category>
          </entry>
          <entry name="empty-char">
            <characteristic/>
          </entry>
        </application-filter>""")
        out = export_application_filters(root)
        assert out == [
            {"name": "empty-char"},
            {"name": "no-char", "category": ["networking"]},
        ]
        for item in out:
            for field in CHARACTERISTIC_BOOL_FIELDS:
                assert field not in item

    def test_unknown_characteristic_emits_warning_direct_and_build_export(self):
        vsys = vsys_root("""
        <application-filter>
          <entry name="filter-with-unknown">
            <characteristic>
              <member>evades</member>
              <member>supports-ipv6</member>
              <member>bogus-trait</member>
            </characteristic>
          </entry>
        </application-filter>""")
        shared = shared_root("""
        <application-filter>
          <entry name="a-shared-unknown">
            <characteristic>
              <member>used-by-ransomware</member>
            </characteristic>
          </entry>
        </application-filter>""")

        warns: list[dict] = []
        out = export_application_filters(vsys, shared, warnings=warns)
        assert out == [
            {"name": "a-shared-unknown"},
            {"name": "filter-with-unknown", "evasive": True},
        ]
        assert len(warns) == 3
        assert [w["object_path"] for w in warns] == [
            "objects/application_filters/a-shared-unknown",
            "objects/application_filters/filter-with-unknown",
            "objects/application_filters/filter-with-unknown",
        ]
        for w in warns:
            assert w["severity"] == "warn"
        assert "a-shared-unknown" in warns[0]["message"]
        assert "used-by-ransomware" in warns[0]["message"]
        assert "filter-with-unknown" in warns[1]["message"]
        assert "supports-ipv6" in warns[1]["message"]
        assert "filter-with-unknown" in warns[2]["message"]
        assert "bogus-trait" in warns[2]["message"]

        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys, shared, None, "unknown-char.xml", "vsys1",
        )
        af_warns = [
            w for w in data["migration_warnings"]
            if w["object_path"].startswith("objects/application_filters/")
        ]
        assert af_warns == warns
        assert data["objects"]["application_filters"] == out

    def test_sample_config_app_filter_risky(self):
        vsys, shared, network = sample_roots()
        data = build_export(
            ET.fromstring(SAMPLE_CONFIG_XML),
            vsys, shared, network, "sample.xml", "vsys1",
        )
        by_name = {f["name"]: f for f in data["objects"]["application_filters"]}
        risky = by_name["app-filter-risky"]
        assert risky["evasive"] is True
        for field in CHARACTERISTIC_BOOL_FIELDS:
            if field != "evasive":
                assert field not in risky
        shared_f = by_name["app-filter-shared"]
        for field in CHARACTERISTIC_BOOL_FIELDS:
            assert field not in shared_f
        af_warns = [
            w for w in data["migration_warnings"]
            if w["object_path"].startswith("objects/application_filters/")
        ]
        assert af_warns == []

    def test_contract_with_scm_sdk(self):
        pytest.importorskip("scm")
        from scm.models.objects.application_filters import ApplicationFiltersCreateModel

        from export.objects import APPLICATION_FILTER_CHARACTERISTIC_MAP

        model_fields = ApplicationFiltersCreateModel.model_fields
        for field in APPLICATION_FILTER_CHARACTERISTIC_MAP.values():
            assert field in model_fields, f"Mapped field {field!r} missing from SDK model"

        root = vsys_root("""
        <application-filter>
          <entry name="sdk-full">
            <category><member>business-systems</member></category>
            <subcategory><member>general-business</member></subcategory>
            <technology><member>client-server</member></technology>
            <risk><member>4</member><member>5</member></risk>
            <new-appid>yes</new-appid>
            <exclude><member>corp-erp</member></exclude>
            <characteristic>
              <member>evades</member>
              <member>pervasive</member>
              <member>excessive-bandwidth-use</member>
              <member>used-by-malware</member>
              <member>transfers-files</member>
              <member>has-known-vulnerabilities</member>
              <member>tunnels-other-apps</member>
              <member>prone-to-misuse</member>
              <member>is-saas</member>
              <member>unknown-ignored-from-payload</member>
            </characteristic>
          </entry>
        </application-filter>""")
        warns: list[dict] = []
        exported = export_application_filters(root, warnings=warns)
        assert len(warns) == 1
        validated = ApplicationFiltersCreateModel(folder="All", **exported[0])
        assert validated.sub_category == ["general-business"]
        for field in CHARACTERISTIC_BOOL_FIELDS:
            assert getattr(validated, field) is True

        vsys, shared, _ = sample_roots()
        for item in export_application_filters(vsys, shared):
            ApplicationFiltersCreateModel(folder="All", **item)
