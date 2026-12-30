"""Field-asserting tests for export_custom_applications() — issue #92 backfill.

Shared-scope merge coverage added for #121: vsys + shared via iter_entries,
the #107 convention (same-name entries in both scopes are BOTH kept).
"""
from __future__ import annotations

from export.objects import export_custom_applications
from export_fixtures import shared_root, vsys_root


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
        from viewer_harness import sample_roots

        vsys, shared, _ = sample_roots()
        apps = {a["name"]: a for a in export_custom_applications(vsys, shared)}
        assert apps["app-custom"]["ports"] == ["tcp/8443"]

    def test_contract_with_scm_sdk(self):
        import pytest

        pytest.importorskip("scm")
        from scm.models.objects.application import ApplicationCreateModel

        from viewer_harness import sample_roots

        vsys, shared, _ = sample_roots()
        for app in export_custom_applications(vsys, shared):
            # folder/snippet are migration-time concerns scm-mcp supplies;
            # the export itself carries object content only (suite convention).
            ApplicationCreateModel(folder="All", **app)
            # No fields beyond the model's (acceptance: validates cleanly).
            assert set(app) <= set(ApplicationCreateModel.model_fields)
