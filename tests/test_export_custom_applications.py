"""Field-asserting tests for export_custom_applications() — issue #92 backfill.

Shared-scope merge coverage added for #121: vsys + shared via iter_entries,
the #107 convention (same-name entries in both scopes are BOTH kept).

Default-port coverage added for #167: `<default><port><member>` values are
emitted as SCM `ports` verbatim in XML order (both scopes); the key is omitted
when no port members exist. `<default><ident-by-ip-protocol>` is deliberately
NOT exported — pan-scm-sdk 0.14.0 Application has no field for it.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from export.objects import export_custom_applications
from export.writer import build_export
from export_fixtures import shared_root, vsys_root
from tests.sample_config import SAMPLE_CONFIG_XML
from viewer_harness import sample_roots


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

    def test_default_ports_emitted_in_xml_order(self):
        """#167: <default><port><member> text becomes `ports` verbatim, XML order."""
        root = vsys_root("""
        <application>
          <entry name="custom-ports">
            <default>
              <port>
                <member>udp/53</member>
                <member>tcp/8443</member>
              </port>
            </default>
          </entry>
        </application>""")
        assert export_custom_applications(root)[0]["ports"] == ["udp/53", "tcp/8443"]

    def test_ident_by_ip_protocol_not_in_ports(self):
        """#167: ident-by-ip-protocol is scoped out — `ports` holds port members only."""
        root = vsys_root("""
        <application>
          <entry name="mixed-default">
            <default>
              <port><member>tcp/8443</member></port>
              <ident-by-ip-protocol>
                <ip-protocol><member>6</member></ip-protocol>
              </ident-by-ip-protocol>
            </default>
          </entry>
        </application>""")
        entry = export_custom_applications(root)[0]
        assert entry["ports"] == ["tcp/8443"]

    def test_no_port_members_omits_ports(self):
        """#167: absent <default>, empty <default/>, and ip-proto-only entries
        all omit the `ports` key entirely (SCM None)."""
        root = vsys_root("""
        <application>
          <entry name="no-default"/>
          <entry name="empty-default"><default/></entry>
          <entry name="ip-proto-only">
            <default>
              <ident-by-ip-protocol>
                <ip-protocol><member>6</member></ip-protocol>
              </ident-by-ip-protocol>
            </default>
          </entry>
        </application>""")
        out = {a["name"]: a for a in export_custom_applications(root)}
        for name in ("no-default", "empty-default", "ip-proto-only"):
            assert "ports" not in out[name], name

    def test_default_ports_exported_for_shared_scope(self):
        """#167: port extraction applies to shared entries and both scopes
        keep their own ports under the #107 no-dedupe convention."""
        shared = shared_root(
            '<application><entry name="s-app"><default>'
            '<port><member>tcp/443</member></port>'
            '</default></entry></application>')
        assert export_custom_applications(None, shared)[0]["ports"] == ["tcp/443"]

        vsys = vsys_root(
            '<application><entry name="dup"><default>'
            '<port><member>tcp/80</member></port>'
            '</default></entry></application>')
        shared = shared_root(
            '<application><entry name="dup"><default>'
            '<port><member>tcp/443</member></port>'
            '</default></entry></application>')
        out = export_custom_applications(vsys, shared)
        assert [a["ports"] for a in out] == [["tcp/80"], ["tcp/443"]]


def _sample_export() -> dict:
    vsys, shared, network = sample_roots()
    return build_export(
        ET.fromstring(SAMPLE_CONFIG_XML), vsys, shared, network,
        "sample.xml", "vsys1",
    )


def test_sample_config_app_custom_exports_ports():
    """#167 AC: the canonical sample fixture's app-custom exports ports=["tcp/8443"]."""
    apps = {a["name"]: a for a in _sample_export()["objects"]["custom_applications"]}
    assert apps["app-custom"]["ports"] == ["tcp/8443"]
    assert "ports" not in apps["app-shared"]


def test_exported_custom_applications_validate_against_scm_sdk():
    """#167 AC: every exported dict (with `ports`) validates against the
    pan-scm-sdk 0.14.0 ApplicationCreateModel (extra="forbid")."""
    import pytest

    pytest.importorskip("scm")
    from scm.models.objects.application import ApplicationCreateModel

    exported = _sample_export()["objects"]["custom_applications"]
    assert any("ports" in a for a in exported)
    for app in exported:
        ApplicationCreateModel(folder="All", **app)
