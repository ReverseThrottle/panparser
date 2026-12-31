"""Field-asserting tests for export_authentication_profiles() — issue #92 backfill.

Covers every method mapping (local-database / ldap / radius / saml-idp /
tacplus / kerberos), the ldap/radius sub-fields, and unknown-method omission.

user_domain and multi_factor_auth coverage: the viewer already reads
``<user-domain>`` and ``<multi-factor-auth>/<mfa-enable>``, and SCM models
both fields. The MFA dict key is pinned as AUTH_PROFILE_MFA_ENABLE_KEY
(``"mfa_enable"``) because pan-scm-sdk leaves multi_factor_auth untyped.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from export.objects import AUTH_PROFILE_MFA_ENABLE_KEY, export_authentication_profiles
from export.writer import build_export
from export_fixtures import shared_root, vsys_root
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

    def test_user_domain_present(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="p"><user-domain>example.local</user-domain></entry>
        </authentication-profile>""")
        assert export_authentication_profiles(root) == [
            {"name": "p", "user_domain": "example.local"},
        ]

    def test_user_domain_absent_or_empty_omits_key(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="absent"/>
          <entry name="empty"><user-domain></user-domain></entry>
          <entry name="whitespace"><user-domain>  </user-domain></entry>
        </authentication-profile>""")
        for p in export_authentication_profiles(root):
            assert "user_domain" not in p, p

    def test_mfa_enable_yes_no_absent(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="mfa-yes">
            <multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth>
          </entry>
          <entry name="mfa-no">
            <multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth>
          </entry>
          <entry name="mfa-empty-parent"><multi-factor-auth/></entry>
          <entry name="mfa-absent"/>
        </authentication-profile>""")
        by_name = {p["name"]: p for p in export_authentication_profiles(root)}
        assert by_name["mfa-yes"]["multi_factor_auth"][AUTH_PROFILE_MFA_ENABLE_KEY] is True
        assert by_name["mfa-no"]["multi_factor_auth"][AUTH_PROFILE_MFA_ENABLE_KEY] is False
        assert "multi_factor_auth" not in by_name["mfa-empty-parent"]
        assert "multi_factor_auth" not in by_name["mfa-absent"]

    def test_unmapped_mfa_child_warns_naming_profile_and_tag(self):
        root = vsys_root("""
        <authentication-profile>
          <entry name="mfa-extra">
            <multi-factor-auth>
              <mfa-enable>yes</mfa-enable>
              <factors><member>okta-push</member></factors>
            </multi-factor-auth>
          </entry>
        </authentication-profile>""")
        p = export_authentication_profiles(root)[0]
        assert p["multi_factor_auth"] == {AUTH_PROFILE_MFA_ENABLE_KEY: True}
        assert "factors" not in p["multi_factor_auth"]
        notes = " ".join(p["_migration_notes"])
        assert "mfa-extra" in notes
        assert "factors" in notes

    def test_user_domain_and_mfa_on_vsys_and_shared(self):
        vsys = vsys_root("""
        <authentication-profile>
          <entry name="vsys-mfa">
            <user-domain>vsys.local</user-domain>
            <multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth>
          </entry>
        </authentication-profile>""")
        shared = shared_root("""
        <authentication-profile>
          <entry name="shared-mfa">
            <user-domain>shared.local</user-domain>
            <multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth>
          </entry>
        </authentication-profile>""")
        by_name = {p["name"]: p for p in export_authentication_profiles(vsys, shared)}
        assert by_name["vsys-mfa"]["user_domain"] == "vsys.local"
        assert by_name["vsys-mfa"]["multi_factor_auth"][AUTH_PROFILE_MFA_ENABLE_KEY] is False
        assert by_name["shared-mfa"]["user_domain"] == "shared.local"
        assert by_name["shared-mfa"]["multi_factor_auth"][AUTH_PROFILE_MFA_ENABLE_KEY] is True

    def test_sample_config_auth_local_user_domain_and_mfa(self):
        vsys, shared, _ = sample_roots()
        by_name = {p["name"]: p for p in export_authentication_profiles(vsys, shared)}
        local = by_name["auth-local"]
        assert local["user_domain"] == "example.local"
        assert local["multi_factor_auth"][AUTH_PROFILE_MFA_ENABLE_KEY] is True
        # Viewer rows without those elements must not grow sentinel keys.
        assert "user_domain" not in by_name["auth-nomethod"]
        assert "multi_factor_auth" not in by_name["auth-nomethod"]
        assert "user_domain" not in by_name["auth-vsys"]
        assert "multi_factor_auth" not in by_name["auth-vsys"]

    def test_build_export_surfaces_unmapped_mfa_child_and_strips_notes(self):
        vsys = vsys_root("""
        <authentication-profile>
          <entry name="mfa-extra">
            <multi-factor-auth>
              <mfa-enable>yes</mfa-enable>
              <factors><member>okta-push</member></factors>
            </multi-factor-auth>
          </entry>
        </authentication-profile>""")
        data = build_export(
            ET.fromstring("<config version='11.1.0'/>"),
            vsys, None, None, "mfa-extra.xml", "vsys1",
        )
        profile = data["objects"]["authentication_profiles"][0]
        assert profile["name"] == "mfa-extra"
        assert profile["multi_factor_auth"][AUTH_PROFILE_MFA_ENABLE_KEY] is True
        assert "_migration_notes" not in profile
        warns = [
            w for w in data["migration_warnings"]
            if w["object_path"] == "objects/authentication_profiles/mfa-extra"
        ]
        assert len(warns) == 1
        assert warns[0]["severity"] == "warn"
        assert "mfa-extra" in warns[0]["message"]
        assert "factors" in warns[0]["message"]

    def test_contract_with_scm_sdk(self):
        pytest.importorskip("scm")
        from scm.models.identity.authentication_profiles import (
            AuthenticationProfileCreateModel,
        )

        assert AUTH_PROFILE_MFA_ENABLE_KEY == "mfa_enable"
        assert "user_domain" in AuthenticationProfileCreateModel.model_fields
        assert "multi_factor_auth" in AuthenticationProfileCreateModel.model_fields

        root = vsys_root("""
        <authentication-profile>
          <entry name="auth-local">
            <method><local-database/></method>
            <multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth>
            <allow-list><member>all</member></allow-list>
            <user-domain>example.local</user-domain>
          </entry>
          <entry name="mfa-no">
            <multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth>
          </entry>
          <entry name="bare"/>
        </authentication-profile>""")
        for profile in export_authentication_profiles(root):
            payload = {k: v for k, v in profile.items() if k != "_migration_notes"}
            AuthenticationProfileCreateModel(folder="All", **payload)
            assert set(payload) <= set(AuthenticationProfileCreateModel.model_fields)

        vsys, shared, _ = sample_roots()
        for profile in export_authentication_profiles(vsys, shared):
            payload = {k: v for k, v in profile.items() if k != "_migration_notes"}
            AuthenticationProfileCreateModel(folder="All", **payload)
            assert set(payload) <= set(AuthenticationProfileCreateModel.model_fields)
