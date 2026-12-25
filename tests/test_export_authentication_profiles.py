"""Field-asserting tests for export_authentication_profiles() — issue #92 backfill.

Covers every method mapping (local-database / ldap / radius / saml-idp /
tacplus / kerberos), the ldap/radius sub-fields, and unknown-method omission,
plus the #171 user_domain / multi_factor_auth coverage.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from export.objects import export_authentication_profiles
from export.writer import build_export
from export_fixtures import vsys_root, shared_root
from sample_config import SAMPLE_CONFIG_XML
from viewer_harness import sample_roots


class TestExportAuthenticationProfiles:
    def test_none_root(self):
        assert export_authentication_profiles(None) == []

    def test_missing_container(self):
        assert export_authentication_profiles(vsys_root("<server-profile/>")) == []

    def test_ldap_method_full_and_bare(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="auth-ldap">
            <description>corp LDAP</description>
            <allow-list><member>all</member></allow-list>
            <method><ldap>
              <server-profile>corp-ldap</server-profile>
              <login-attribute>sAMAccountName</login-attribute>
            </ldap></method>
          </entry>
          <entry name="auth-ldap-bare"><method><ldap/></method></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "auth-ldap", "description": "corp LDAP", "allow_list": ["all"],
             "method": {"ldap": {"server_profile": "corp-ldap",
                                 "login_attribute": "sAMAccountName"}}},
            {"name": "auth-ldap-bare", "method": {"ldap": {}}},
        ]

    def test_radius_method_full_and_bare(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="auth-radius"><method><radius><server-profile>corp-radius</server-profile></radius></method></entry>
          <entry name="auth-radius-bare"><method><radius/></method></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "auth-radius", "method": {"radius": {"server_profile": "corp-radius"}}},
            {"name": "auth-radius-bare", "method": {"radius": {}}},
        ]

    def test_simple_method_mappings(self):
        for panos_tag, scm_key in (
            ("local-database", "local_database"),
            ("saml-idp", "saml_idp"),
            ("tacplus", "tacplus"),
            ("kerberos", "kerberos"),
        ):
            root = vsys_root(f'<authentication-profile><entry name="p"><method><{panos_tag}/></method></entry></authentication-profile>')
            assert export_authentication_profiles(root) == [
                {"name": "p", "method": {scm_key: {}}},
            ], panos_tag

    def test_unknown_or_absent_method_omitted(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="no-method"/>
          <entry name="unknown-method"><method><smart-card/></method></entry>
          <entry name="empty-method"><method/></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "empty-method"},
            {"name": "no-method"},
            {"name": "unknown-method"},
        ]

    def test_sorted_case_insensitive(self):
        root = vsys_root('<authentication-profile><entry name="Z-auth"/><entry name="a-auth"/></authentication-profile>')
        assert [p["name"] for p in export_authentication_profiles(root)] == ["a-auth", "Z-auth"]

    # --- issue #171: user_domain + multi_factor_auth ---

    def test_user_domain_emitted_when_present_omitted_when_empty(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="a-present"><user-domain>corp.local</user-domain></entry>
          <entry name="b-absent"/>
          <entry name="c-empty"><user-domain/></entry>
          <entry name="d-blank"><user-domain>   </user-domain></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "a-present", "user_domain": "corp.local"},
            {"name": "b-absent"},
            {"name": "c-empty"},
            {"name": "d-blank"},
        ]

    def test_mfa_enable_yes_true_no_false(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="on"><multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth></entry>
          <entry name="off"><multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "off", "multi_factor_auth": {"mfa_enable": False}},
            {"name": "on", "multi_factor_auth": {"mfa_enable": True}},
        ]

    def test_mfa_absent_and_empty_block_omit_key(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="absent"/>
          <entry name="empty-block"><multi-factor-auth/></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "absent"},
            {"name": "empty-block"},
        ]

    def test_unmapped_mfa_child_tag_noted_and_not_emitted(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="mfa-extra"><multi-factor-auth>
            <mfa-enable>yes</mfa-enable>
            <mfa-timeout>3600</mfa-timeout>
          </multi-factor-auth></entry>
        </authentication-profile>""")
        p = export_authentication_profiles(root)[0]
        assert p["multi_factor_auth"] == {"mfa_enable": True}
        assert "mfa-timeout" in p["_migration_notes"][0]
        assert "mfa-timeout" not in p["multi_factor_auth"]

    def test_vsys_and_shared_scope_both_emit_fields(self):
        vsys = vsys_root("""
        <authentication-profile><entry name="v">
          <multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth>
          <user-domain>v.local</user-domain>
        </entry></authentication-profile>""")
        shared = shared_root("""
        <authentication-profile><entry name="s">
          <multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth>
          <user-domain>s.local</user-domain>
        </entry></authentication-profile>""")
        assert export_authentication_profiles(vsys, shared) == [
            {"name": "s", "user_domain": "s.local", "multi_factor_auth": {"mfa_enable": True}},
            {"name": "v", "user_domain": "v.local", "multi_factor_auth": {"mfa_enable": False}},
        ]


def _build_vsys(inner: str) -> dict:
    root = ET.fromstring(
        "<config version='11.1.0'><devices><entry name='localhost.localdomain'>"
        "<deviceconfig/></entry></devices></config>"
    )
    return build_export(root, vsys_root(inner), None, None, "auth.xml", "vsys1")


class TestAuthenticationProfileMigrationWarning:
    def test_unmapped_mfa_child_tag_warns_with_profile_and_tag(self):
        data = _build_vsys("""
        <authentication-profile>
          <entry name="auth-extra"><multi-factor-auth>
            <mfa-enable>yes</mfa-enable>
            <mfa-timeout>3600</mfa-timeout>
          </multi-factor-auth></entry>
        </authentication-profile>""")
        warns = [
            w for w in data["migration_warnings"]
            if w["object_path"] == "objects/authentication_profiles/auth-extra"
        ]
        assert len(warns) == 1
        assert warns[0]["severity"] == "warn"
        assert "mfa-timeout" in warns[0]["message"]


@pytest.fixture(scope="module")
def export_data():
    vsys, shared, network = sample_roots()
    return build_export(
        ET.fromstring(SAMPLE_CONFIG_XML), vsys, shared, network,
        "sample.xml", "vsys1",
    )


class TestAuthenticationProfileSampleFixture:
    def test_auth_local_carries_user_domain_and_mfa(self, export_data):
        profiles = {p["name"]: p for p in export_data["objects"]["authentication_profiles"]}
        assert profiles["auth-local"]["user_domain"] == "example.local"
        assert profiles["auth-local"]["multi_factor_auth"]["mfa_enable"] is True

    def test_profiles_without_fields_omit_both_keys(self, export_data):
        profiles = {p["name"]: p for p in export_data["objects"]["authentication_profiles"]}
        for name in ("auth-nomethod", "auth-vsys"):
            assert "user_domain" not in profiles[name], name
            assert "multi_factor_auth" not in profiles[name], name

    def test_sample_has_no_auth_profile_migration_warnings(self, export_data):
        assert not [
            w for w in export_data["migration_warnings"]
            if w["object_path"].startswith("objects/authentication_profiles/")
        ]


class TestAuthenticationProfileSdkContract:
    def test_sample_and_new_fields_validate_against_create_model(self):
        pytest.importorskip("scm")
        from scm.models.identity.authentication_profiles import (
            AuthenticationProfileCreateModel,
        )
        vsys, shared, _ = sample_roots()
        profiles = export_authentication_profiles(vsys, shared)
        profiles += export_authentication_profiles(vsys_root("""
        <authentication-profile>
          <entry name="sdk-mfa-on"><multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth>
            <user-domain>example.local</user-domain></entry>
          <entry name="sdk-mfa-off"><multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth></entry>
        </authentication-profile>"""))
        for p in profiles:
            payload = {k: v for k, v in p.items() if k != "_migration_notes"}
            AuthenticationProfileCreateModel(folder="vsys1", **payload)
