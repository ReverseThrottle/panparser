"""Regression guards for the IKE certificate-auth export contract and CI verify-flows.

Mechanically guards against four repeated review-failure modes:
1. Unverified test runs (CI enforces tests execute with >0 collected and 0 failures).
2. Unfinished rebases / unresolved conflict markers in tracked files.
3. Silently skipped SDK contract tests (`pytest.importorskip("scm")`).
4. Incorrect nested `CertificateAuth.local_certificate` keys (in pan-scm-sdk 0.14.0,
   `local_certificate` is typed `Dict[str, Any]`, so Pydantic `extra="forbid"` accepts
   empty `{}` or wrong nested keys like `certificate`; only `local_certificate_name`
   with a non-empty string value is valid).
"""
from __future__ import annotations

import ast
import json
import re
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from export.writer import build_export

ROOT = Path(__file__).resolve().parent.parent
VERIFY_FLOWS_YML = ROOT / ".github" / "workflows" / "verify-flows.yml"

PLACEHOLDER_PSK = "MIGRATION-PLACEHOLDER-PSK"
FAKE_PSK_MARKER = "FAKE-TEST-PSK-DO-NOT-USE"
FAKE_PRIVKEY_MARKER = "FAKE-TEST-PRIVATE-KEY-DO-NOT-USE"

_SHA_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$"
)
_ALLOWED_CERT_AUTH_KEYS = frozenset({
    "local_certificate",
    "certificate_profile",
    "allow_id_payload_mismatch",
    "strict_validation_revocation",
    "use_management_as_source",
})


def _strip_comment(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    return re.split(r"\s+#", line, maxsplit=1)[0]


def assert_valid_ike_auth_contract(auth: dict) -> None:
    """Assert an exported IKE gateway's `authentication` dict obeys the SCM contract.

    Accepts either:
    - Placeholder PSK (`{"pre_shared_key": {"key": "MIGRATION-PLACEHOLDER-PSK"}}`), or
    - CertificateAuth with non-empty `local_certificate.local_certificate_name` and no
      untyped/wrong nested keys (guarding the `Dict[str, Any]` blind spot in
      `pan-scm-sdk==0.14.0`).
    """
    assert isinstance(auth, dict) and len(auth) == 1, (
        f"authentication must contain exactly one mutually exclusive method; got {auth!r}"
    )
    if "pre_shared_key" in auth:
        assert auth == {"pre_shared_key": {"key": PLACEHOLDER_PSK}}, (
            f"PSK auth must use placeholder PSK; got {auth!r}"
        )
        return

    assert "certificate" in auth, f"unsupported authentication method: {auth!r}"
    cert = auth["certificate"]
    assert isinstance(cert, dict) and cert, (
        "CertificateAuth must not be empty; skip or fall back with a warning instead"
    )
    unexpected = set(cert) - _ALLOWED_CERT_AUTH_KEYS
    assert not unexpected, f"unexpected CertificateAuth key(s): {sorted(unexpected)}"

    local_cert = cert.get("local_certificate")
    assert isinstance(local_cert, dict), (
        f"CertificateAuth.local_certificate must be a dict; got {local_cert!r}"
    )
    assert set(local_cert) == {"local_certificate_name"}, (
        "CertificateAuth.local_certificate must use exact key 'local_certificate_name' "
        f"(pan-scm-sdk types it as Dict[str, Any]); got keys {sorted(local_cert)}"
    )
    cert_name = local_cert["local_certificate_name"]
    assert isinstance(cert_name, str) and cert_name.strip(), (
        f"local_certificate_name must be a non-empty string; got {cert_name!r}"
    )

    if "certificate_profile" in cert:
        profile = cert["certificate_profile"]
        assert isinstance(profile, str) and profile.strip(), (
            f"certificate_profile must be a non-empty string; got {profile!r}"
        )

    for bool_key in (
        "allow_id_payload_mismatch",
        "strict_validation_revocation",
        "use_management_as_source",
    ):
        if bool_key in cert:
            assert isinstance(cert[bool_key], bool), (
                f"CertificateAuth.{bool_key} must be a bool; got {cert[bool_key]!r}"
            )


def _ike_config_xml() -> ET.Element:
    return ET.fromstring(f"""
    <config version="10.2.0">
      <devices>
        <entry name="localhost.localdomain">
          <network>
            <ike>
              <gateway>
                <entry name="gw-psk">
                  <peer-address><ip>203.0.113.10</ip></peer-address>
                  <authentication>
                    <pre-shared-key><key>{FAKE_PSK_MARKER}</key></pre-shared-key>
                  </authentication>
                  <protocol>
                    <version>ikev2</version>
                    <ikev2><ike-crypto-profile>default</ike-crypto-profile></ikev2>
                  </protocol>
                </entry>
                <entry name="gw-cert-direct">
                  <peer-address><ip>203.0.113.11</ip></peer-address>
                  <authentication>
                    <certificate>
                      <local-certificate>vpn-cert</local-certificate>
                      <certificate-profile>cert-profile-1</certificate-profile>
                      <private-key>{FAKE_PRIVKEY_MARKER}</private-key>
                    </certificate>
                  </authentication>
                  <local-id><type>ipaddr</type><id>192.0.2.1</id></local-id>
                  <peer-id><type>ipaddr</type><id>203.0.113.11</id></peer-id>
                  <protocol>
                    <version>ikev2</version>
                    <ikev2><ike-crypto-profile>default</ike-crypto-profile></ikev2>
                  </protocol>
                </entry>
                <entry name="gw-cert-nested-name">
                  <peer-address><ip>203.0.113.12</ip></peer-address>
                  <authentication>
                    <certificate>
                      <local-certificate><name>vpn-cert-nested</name></local-certificate>
                    </certificate>
                  </authentication>
                  <protocol>
                    <version>ikev2</version>
                    <ikev2><ike-crypto-profile>default</ike-crypto-profile></ikev2>
                  </protocol>
                </entry>
                <entry name="gw-cert-legacy">
                  <peer-address><ip>203.0.113.13</ip></peer-address>
                  <authentication>
                    <certificate>
                      <local-cert>vpn-cert-legacy</local-cert>
                    </certificate>
                  </authentication>
                  <protocol>
                    <version>ikev1</version>
                    <ikev1><ike-crypto-profile>default</ike-crypto-profile></ikev1>
                  </protocol>
                </entry>
                <entry name="gw-cert-empty">
                  <peer-address><ip>203.0.113.14</ip></peer-address>
                  <authentication>
                    <certificate/>
                  </authentication>
                  <protocol>
                    <version>ikev2</version>
                    <ikev2><ike-crypto-profile>default</ike-crypto-profile></ikev2>
                  </protocol>
                </entry>
              </gateway>
            </ike>
          </network>
          <vsys>
            <entry name="vsys1"/>
          </vsys>
        </entry>
      </devices>
    </config>
    """)


def _run_ike_export() -> dict:
    root = _ike_config_xml()
    device = root.find("devices/entry")
    vsys_root = device.find("vsys/entry")
    network_root = device.find("network")
    return build_export(
        root=root,
        vsys_root=vsys_root,
        shared_root=None,
        network_root=network_root,
        source_file="fixture.xml",
        vsys="vsys1",
    )


class TestIkeCertificateAuthContract:
    def test_validator_accepts_valid_psk_and_documented_certificate_auth(self):
        assert_valid_ike_auth_contract({"pre_shared_key": {"key": PLACEHOLDER_PSK}})
        assert_valid_ike_auth_contract({
            "certificate": {
                "local_certificate": {"local_certificate_name": "vpn-cert"},
                "certificate_profile": "cert-profile-1",
            }
        })

    @pytest.mark.parametrize("bad_auth", [
        {},
        {"certificate": {}},
        {"certificate": {"local_certificate": {}}},
        {"certificate": {"local_certificate": {"certificate": "vpn-cert"}}},
        {"certificate": {"local_certificate": {"name": "vpn-cert"}}},
        {"certificate": {"local_certificate": {"local_certificate_name": "   "}}},
        {
            "certificate": {
                "local_certificate": {
                    "local_certificate_name": "vpn-cert",
                    "certificate": "extra-wrong-key",
                }
            }
        },
        {
            "pre_shared_key": {"key": PLACEHOLDER_PSK},
            "certificate": {"local_certificate": {"local_certificate_name": "vpn-cert"}},
        },
    ])
    def test_validator_rejects_empty_and_wrong_nested_certificate_auth_keys(self, bad_auth):
        with pytest.raises(AssertionError):
            assert_valid_ike_auth_contract(bad_auth)

    def test_build_export_ike_cert_gateways_are_schema_clean_and_warned(self):
        exported = _run_ike_export()

        serialized = json.dumps(exported)
        assert FAKE_PSK_MARKER not in serialized
        assert FAKE_PRIVKEY_MARKER not in serialized

        gateways = exported["network"]["ike_gateways"]
        assert [gw["name"] for gw in gateways] == [
            "gw-psk",
            "gw-cert-direct",
            "gw-cert-nested-name",
            "gw-cert-legacy",
            "gw-cert-empty",
        ]
        for gw in gateways:
            assert not any(k.startswith("_") for k in gw), (
                f"internal metadata key leaked in serialized gateway: {gw!r}"
            )
            assert_valid_ike_auth_contract(gw["authentication"])

        # Certificate-authenticated gateways must never be silently rewritten
        # to placeholder PSK without a per-gateway migration warning, and an
        # empty <certificate/> block must never export empty CertificateAuth.
        gateways_by_name = {gw["name"]: gw for gw in gateways}
        warnings_by_path: dict[str, list[str]] = {}
        for warning in exported["migration_warnings"]:
            warnings_by_path.setdefault(warning["object_path"], []).append(warning["message"])

        for cert_gw in (
            "gw-cert-direct",
            "gw-cert-nested-name",
            "gw-cert-legacy",
            "gw-cert-empty",
        ):
            gw = gateways_by_name[cert_gw]
            if "pre_shared_key" in gw["authentication"]:
                msgs = warnings_by_path.get(f"network/ike_gateways/{cert_gw}", [])
                assert any("certificate authentication" in m.lower() for m in msgs), (
                    f"expected certificate-auth migration warning when {cert_gw} falls back to PSK; got {msgs!r}"
                )

        assert "certificate" not in gateways_by_name["gw-cert-empty"]["authentication"], (
            "empty <certificate/> must not export empty CertificateAuth"
        )
        assert "network/ike_gateways/gw-psk" not in warnings_by_path

    def test_ike_certificate_auth_sdk_contract(self):
        """Pinned pan-scm-sdk contract: build_export() payloads validate and
        CertificateAuth.local_certificate pins `local_certificate_name`."""
        pytest.importorskip("scm")
        from pydantic import ValidationError
        from scm.models.network.ike_gateway import CertificateAuth, IKEGatewayCreateModel

        exported = _run_ike_export()
        for gw in exported["network"]["ike_gateways"]:
            model = IKEGatewayCreateModel(folder="vsys1", **gw)
            dumped = model.model_dump(exclude_none=True)
            assert_valid_ike_auth_contract(dumped["authentication"])

        # Pin the exact nested key on CertificateAuth because pan-scm-sdk 0.14.0
        # types local_certificate as Dict[str, Any] (extra="forbid" cannot catch
        # wrong nested keys like {"certificate": ...} or empty CertificateAuth {}).
        protocol_v2 = {
            "version": "ikev2",
            "ikev2": {"ike_crypto_profile": "default"},
        }
        cert_model = IKEGatewayCreateModel(
            name="gw-cert-contract",
            folder="vsys1",
            peer_address={"ip": "203.0.113.99"},
            protocol=protocol_v2,
            authentication={
                "certificate": {
                    "local_certificate": {"local_certificate_name": "vpn-cert"},
                    "certificate_profile": "cert-profile-1",
                }
            },
        )
        dumped_auth = cert_model.model_dump(exclude_none=True)["authentication"]
        assert dumped_auth == {
            "certificate": {
                "local_certificate": {"local_certificate_name": "vpn-cert"},
                "certificate_profile": "cert-profile-1",
            }
        }
        assert_valid_ike_auth_contract(dumped_auth)

        # Confirm the Dict[str, Any] blind spot in pan-scm-sdk 0.14.0 is caught
        # by assert_valid_ike_auth_contract even when Pydantic accepts the payload.
        for bad_cert in (
            {},
            {"local_certificate": {"certificate": "vpn-cert"}},
        ):
            blind_spot_model = IKEGatewayCreateModel(
                name="gw-cert-blind-spot",
                folder="vsys1",
                peer_address={"ip": "203.0.113.100"},
                protocol=protocol_v2,
                authentication={"certificate": bad_cert},
            )
            with pytest.raises(AssertionError):
                assert_valid_ike_auth_contract(
                    blind_spot_model.model_dump(exclude_none=True)["authentication"]
                )

        # Top-level unknown fields on CertificateAuth remain forbidden by Pydantic.
        with pytest.raises(ValidationError):
            CertificateAuth(unknown_field="nope")


class TestVerifyFlowsWorkflow:
    def test_verify_flows_workflow_declares_least_privilege_permissions(self):
        assert VERIFY_FLOWS_YML.exists(), "verify-flows.yml is missing"
        lines = VERIFY_FLOWS_YML.read_text(encoding="utf-8").splitlines()
        perms: dict[str, str] = {}
        in_top_perms = False
        for raw in lines:
            cleaned = _strip_comment(raw).rstrip()
            if not cleaned.strip():
                continue
            if not raw.startswith(" "):
                if cleaned == "permissions:":
                    in_top_perms = True
                    continue
                in_top_perms = False
            elif in_top_perms:
                key, _, val = cleaned.strip().partition(":")
                perms[key.strip()] = val.strip()

        assert perms == {"contents": "read"}, (
            f"verify-flows.yml must declare top-level 'permissions: contents: read' only; got {perms!r}"
        )
        non_comment = "\n".join(_strip_comment(line) for line in lines)
        assert not re.search(
            r"^\s*(?:permissions:\s*(?:write-all|read-all)|[\w-]+:\s*write)\b",
            non_comment,
            re.MULTILINE,
        ), "verify-flows.yml must not grant write or *-all GITHUB_TOKEN permissions"

    def test_verify_flows_workflow_actions_and_pip_are_hardened(self):
        lines = VERIFY_FLOWS_YML.read_text(encoding="utf-8").splitlines()
        refs = []
        for raw in lines:
            cleaned = _strip_comment(raw)
            m = re.match(r"^\s*(?:-\s+)?uses:\s*(\S+)", cleaned)
            if m:
                refs.append(m.group(1))

        assert len(refs) >= 2, f"expected SHA-pinned checkout + setup-python actions; got {refs}"
        for ref in refs:
            assert _SHA_ACTION_RE.match(ref), (
                f"workflow action {ref!r} must be pinned to a full 40-char commit SHA"
            )

        text = VERIFY_FLOWS_YML.read_text(encoding="utf-8")
        assert "persist-credentials: false" in text

        pip_lines = [
            _strip_comment(raw).strip()
            for raw in lines
            if "pip install" in _strip_comment(raw)
        ]
        assert len(pip_lines) == 1, f"expected 1 hash-pinned pip install; got {pip_lines}"
        cmd = pip_lines[0]
        assert "--upgrade" not in cmd and " -U" not in cmd
        assert "--require-hashes" in cmd
        assert "-r .github/requirements-ci.txt" in cmd

    def test_verify_flows_workflow_enforces_all_four_mechanical_guardrails(self):
        text = VERIFY_FLOWS_YML.read_text(encoding="utf-8")
        # 1. Unfinished rebase / conflict marker checks
        assert "rebase-merge" in text
        assert "git diff --check" in text
        assert r"git grep -n -E '^(<<<<<<<|=======|>>>>>>>|\|\|\|\|\|\|\|)($| )'" in text
        # 2. SDK importability check (no silent skip)
        assert "import scm" in text
        assert "CertificateAuth" in text
        assert "IKEGatewayCreateModel" in text
        # 3. Targeted IKE certificate-auth contract + full test suite execution
        assert "tests/test_export_ike_gateways.py" in text
        assert "tests/test_verify_flows.py" in text
        assert "python -m pytest tests/ -rs" in text
        # 4. Zero-skip JUnit enforcement
        assert "--junitxml=" in text
        assert "assert skipped == 0" in text
        assert "test_ike_certificate_auth_sdk_contract" in text

        # 5. Embedded Python verification blocks must parse cleanly.
        py_blocks = re.findall(
            r"python - <<'PY'\n(.*?)\n\s*PY(?:\n|$)", text, re.DOTALL
        )
        assert len(py_blocks) == 2, f"expected 2 embedded JUnit check scripts; got {len(py_blocks)}"
        for block in py_blocks:
            ast.parse(textwrap.dedent(block))
