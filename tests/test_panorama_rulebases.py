"""Synthetic Panorama XML tests for shared and device-group pre/post rulebases.

Covers:
- All 8 rulebase exporters directly with rulebase='pre', 'post', None, and invalid
- Bare Panorama export (no --device-group): <shared> objects + pre/post rulebases
- Device-group export (--device-group): multi-level hierarchy evaluation order
  (pre-rulebase top-down: shared -> ancestors -> child;
   post-rulebase bottom-up: child -> ancestors -> shared)
- --no-ancestors, --no-shared, and --no-ancestors --no-shared (per-folder slice)
- Shadowing / duplicate rule names across scopes (more-specific wins + warn)
- Same rule name across pre-rulebase vs post-rulebase stays distinct
- Unexported rulebase sub-containers (e.g. tunnel-inspect) surfaced as INFO
- --normalize-names compatibility with Panorama rules and 'rulebase' field
- Firewall vsys export unaffected (no 'rulebase' field, ignores shared pre/post)
- write_export stderr summary shows OBJECTS + POLICY and pre/post counts
"""
from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET

import pytest

import panparser
from export.objects import (
    export_app_override_rules,
    export_authentication_rules,
    export_decryption_rules,
    export_dos_protection_rules,
    export_nat_rules,
    export_pbf_rules,
    export_qos_rules,
    export_security_rules,
)
from export.writer import build_export, write_export


def _rule_block(prefix: str) -> str:
    """One synthetic rule of each of the 8 exported rulebase types."""
    return f"""
      <security><rules>
        <entry name="{prefix}-sec">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>{prefix}-addr</member></source>
          <destination><member>any</member></destination>
          <application><member>ssl</member></application>
          <service><member>application-default</member></service>
          <action>allow</action>
        </entry>
      </rules></security>
      <nat><rules>
        <entry name="{prefix}-nat">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>{prefix}-addr</member></source>
          <destination><member>any</member></destination>
          <service>any</service>
        </entry>
      </rules></nat>
      <decryption><rules>
        <entry name="{prefix}-dec">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <action>no-decrypt</action>
        </entry>
      </rules></decryption>
      <authentication><rules>
        <entry name="{prefix}-auth">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <authentication-enforcement>default-web-form</authentication-enforcement>
        </entry>
      </rules></authentication>
      <pbf><rules>
        <entry name="{prefix}-pbf">
          <from><zone><member>trust</member></zone></from>
          <action><discard/></action>
        </entry>
      </rules></pbf>
      <application-override><rules>
        <entry name="{prefix}-app-ovr">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>{prefix}-addr</member></source>
          <destination><member>any</member></destination>
          <protocol>tcp</protocol>
          <port>8080</port>
          <application>ssl</application>
        </entry>
      </rules></application-override>
      <qos><rules>
        <entry name="{prefix}-qos">
          <action><class>4</class></action>
        </entry>
      </rules></qos>
      <dos><rules>
        <entry name="{prefix}-dos">
          <from><zone><member>untrust</member></zone></from>
          <to><zone><member>trust</member></zone></to>
          <action><protect/></action>
        </entry>
      </rules></dos>
    """


PANORAMA_FULL = f"""
<config version="11.1.0">
  <shared>
    <address>
      <entry name="shared-addr"><ip-netmask>10.0.0.1/32</ip-netmask></entry>
      <entry name="shadowed-addr"><ip-netmask>10.0.0.99/32</ip-netmask></entry>
    </address>
    <tag><entry name="shared-tag"/></tag>
    <schedule>
      <entry name="biz-hours"><schedule-type><recurring><daily><member>08:00-17:00</member></daily></recurring></schedule-type></entry>
    </schedule>
    <external-list>
      <entry name="blocklist"><type><ip><url>http://shared.invalid/ip.txt</url></ip></type></entry>
    </external-list>
    <log-settings><profiles><entry name="lfp-shared"/></profiles></log-settings>
    <pre-rulebase>{_rule_block("shared-pre")}</pre-rulebase>
    <post-rulebase>{_rule_block("shared-post")}</post-rulebase>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <device-group>
        <entry name="RootDG">
          <address>
            <entry name="root-addr"><ip-netmask>10.1.0.1/32</ip-netmask></entry>
            <entry name="shadowed-addr"><ip-netmask>10.1.0.99/32</ip-netmask></entry>
          </address>
          <external-list>
            <entry name="blocklist"><type><ip><url>http://root.invalid/ip.txt</url></ip></type></entry>
          </external-list>
          <pre-rulebase>{_rule_block("root-pre")}</pre-rulebase>
          <post-rulebase>{_rule_block("root-post")}</post-rulebase>
        </entry>
        <entry name="MidDG">
          <address>
            <entry name="mid-addr"><ip-netmask>10.2.0.1/32</ip-netmask></entry>
          </address>
          <pre-rulebase>{_rule_block("mid-pre")}</pre-rulebase>
          <post-rulebase>{_rule_block("mid-post")}</post-rulebase>
        </entry>
        <entry name="LeafDG">
          <address>
            <entry name="leaf-addr"><ip-netmask>10.3.0.1/32</ip-netmask></entry>
            <entry name="shadowed-addr"><ip-netmask>10.3.0.99/32</ip-netmask></entry>
          </address>
          <log-settings><profiles><entry name="lfp-leaf"/></profiles></log-settings>
          <pre-rulebase>
            {_rule_block("leaf-pre")}
            <tunnel-inspect><rules>
              <entry name="tun-insp-1"/>
            </rules></tunnel-inspect>
          </pre-rulebase>
          <post-rulebase>
            {_rule_block("leaf-post")}
            <default-security-rules><rules>
              <entry name="intrazone-default"/>
            </rules></default-security-rules>
          </post-rulebase>
        </entry>
      </device-group>
    </entry>
  </devices>
  <readonly>
    <devices>
      <entry name="localhost.localdomain">
        <device-group>
          <entry name="LeafDG"><parent-dg>MidDG</parent-dg></entry>
          <entry name="MidDG"><parent-dg>RootDG</parent-dg></entry>
          <entry name="RootDG"/>
        </device-group>
      </entry>
    </devices>
  </readonly>
</config>
"""

ALL_POLICY_SPECS = (
    ("security_rules", "sec", export_security_rules),
    ("nat_rules", "nat", export_nat_rules),
    ("decryption_rules", "dec", export_decryption_rules),
    ("authentication_rules", "auth", export_authentication_rules),
    ("pbf_rules", "pbf", export_pbf_rules),
    ("application_override_rules", "app-ovr", export_app_override_rules),
    ("qos_rules", "qos", export_qos_rules),
    ("dos_protection_rules", "dos", export_dos_protection_rules),
)


def _cli_export(monkeypatch, tmp_path, xml_text: str, *extra) -> dict:
    cfg = tmp_path / "panorama.xml"
    out = tmp_path / "out.json"
    cfg.write_text(xml_text, encoding="utf-8")
    monkeypatch.setattr(
        sys, "argv",
        ["panparser", str(cfg), "--output", str(out), *extra],
    )
    with pytest.raises(SystemExit) as excinfo:
        panparser.main()
    assert excinfo.value.code == 0
    return json.loads(out.read_text(encoding="utf-8"))


# ── Unit: all 8 rulebase exporters directly ───────────────────────────────────

@pytest.mark.parametrize("policy_key,suffix,exporter", ALL_POLICY_SPECS)
def test_rule_exporters_support_pre_post_and_vsys(policy_key, suffix, exporter):
    scope = ET.fromstring(
        f"<entry name='S'>"
        f"<rulebase>{_rule_block('vsys')}</rulebase>"
        f"<pre-rulebase>{_rule_block('pre')}</pre-rulebase>"
        f"<post-rulebase>{_rule_block('post')}</post-rulebase>"
        f"</entry>"
    )
    vsys_out = exporter(scope)
    assert len(vsys_out) == 1
    assert vsys_out[0]["name"] == f"vsys-{suffix}"
    assert "rulebase" not in vsys_out[0]

    pre_out = exporter(scope, rulebase="pre")
    assert len(pre_out) == 1
    assert pre_out[0]["name"] == f"pre-{suffix}"
    assert pre_out[0]["rulebase"] == "pre"

    post_out = exporter(scope, rulebase="post")
    assert len(post_out) == 1
    assert post_out[0]["name"] == f"post-{suffix}"
    assert post_out[0]["rulebase"] == "post"

    assert exporter(None, rulebase="pre") == []
    assert exporter(None, rulebase="post") == []

    with pytest.raises(ValueError, match="Unsupported rulebase"):
        exporter(scope, rulebase="invalid")


# ── Bare Panorama export (no --device-group -> <shared> scope) ────────────────

def test_bare_panorama_exports_shared_objects_and_pre_post_rules(monkeypatch, tmp_path):
    data = _cli_export(monkeypatch, tmp_path, PANORAMA_FULL)
    assert data["meta"]["vsys"] is None
    assert "device_group" not in data["meta"]
    assert data["meta"]["schema_version"] == "1.2"

    # Shared objects exported; device-group objects excluded
    addr_names = [a["name"] for a in data["objects"]["addresses"]]
    assert addr_names == ["shadowed-addr", "shared-addr"]
    assert [s["name"] for s in data["objects"]["schedules"]] == ["biz-hours"]
    assert [l["name"] for l in data["objects"]["log_forwarding_profiles"]] == ["lfp-shared"]

    # All 8 policy rule types export shared pre then shared post
    for policy_key, suffix, _ in ALL_POLICY_SPECS:
        rules = data["policy"][policy_key]
        assert [(r["name"], r["rulebase"]) for r in rules] == [
            (f"shared-pre-{suffix}", "pre"),
            (f"shared-post-{suffix}", "post"),
        ]

    # INFO warning tells operator only <shared> was exported
    shared_infos = [
        w for w in data["migration_warnings"]
        if w["severity"] == "info" and w["object_path"] == "meta/shared"
    ]
    assert len(shared_infos) == 1
    assert "RootDG" in shared_infos[0]["message"]
    assert "LeafDG" in shared_infos[0]["message"]


def test_bare_panorama_no_shared_exports_empty_policy(monkeypatch, tmp_path):
    data = _cli_export(monkeypatch, tmp_path, PANORAMA_FULL, "--no-shared")
    for policy_key, _, _ in ALL_POLICY_SPECS:
        assert data["policy"][policy_key] == []
    assert data["objects"]["addresses"] == []


# ── Device-group export: hierarchy evaluation order + shadowing ───────────────

def test_device_group_merges_all_8_rule_types_in_panorama_evaluation_order(
    monkeypatch, tmp_path
):
    data = _cli_export(monkeypatch, tmp_path, PANORAMA_FULL, "--device-group", "LeafDG")
    assert data["meta"]["device_group"] == "LeafDG"
    assert data["meta"]["device_group_chain"] == ["LeafDG", "MidDG", "RootDG"]
    assert data["meta"]["vsys"] is None

    # Object shadowing: LeafDG > MidDG > RootDG > shared
    addrs = {a["name"]: a for a in data["objects"]["addresses"]}
    assert sorted(addrs) == ["leaf-addr", "mid-addr", "root-addr", "shadowed-addr", "shared-addr"]
    assert addrs["shadowed-addr"]["ip_netmask"] == "10.3.0.99/32"  # LeafDG wins
    edls = {e["name"]: e for e in data["objects"]["edls"]}
    assert "root.invalid" in json.dumps(edls["blocklist"])  # RootDG beats shared
    assert [l["name"] for l in data["objects"]["log_forwarding_profiles"]] == [
        "lfp-leaf", "lfp-shared"
    ]

    # Rule evaluation order across all 8 rulebase types:
    # - pre-rulebase: top-down (shared -> RootDG -> MidDG -> LeafDG)
    # - post-rulebase: bottom-up (LeafDG -> MidDG -> RootDG -> shared)
    for policy_key, suffix, _ in ALL_POLICY_SPECS:
        rules = data["policy"][policy_key]
        assert [(r["name"], r["rulebase"]) for r in rules] == [
            (f"shared-pre-{suffix}", "pre"),
            (f"root-pre-{suffix}", "pre"),
            (f"mid-pre-{suffix}", "pre"),
            (f"leaf-pre-{suffix}", "pre"),
            (f"leaf-post-{suffix}", "post"),
            (f"mid-post-{suffix}", "post"),
            (f"root-post-{suffix}", "post"),
            (f"shared-post-{suffix}", "post"),
        ]

    # Unexported rulebase sub-containers are surfaced as INFO
    unexp = [
        w["message"] for w in data["migration_warnings"]
        if w["severity"] == "info" and "but not exported" in w["message"]
    ]
    assert len(unexp) == 1
    assert "LeafDG/pre-rulebase/tunnel-inspect" in unexp[0]
    assert "LeafDG/post-rulebase/default-security-rules" in unexp[0]


def test_device_group_no_shared_excludes_shared_rules(monkeypatch, tmp_path):
    data = _cli_export(
        monkeypatch, tmp_path, PANORAMA_FULL,
        "--device-group", "LeafDG", "--no-shared",
    )
    for policy_key, suffix, _ in ALL_POLICY_SPECS:
        assert [(r["name"], r["rulebase"]) for r in data["policy"][policy_key]] == [
            (f"root-pre-{suffix}", "pre"),
            (f"mid-pre-{suffix}", "pre"),
            (f"leaf-pre-{suffix}", "pre"),
            (f"leaf-post-{suffix}", "post"),
            (f"mid-post-{suffix}", "post"),
            (f"root-post-{suffix}", "post"),
        ]
    # Scope info warning omits "> shared" when --no-shared is set
    info = [
        w["message"] for w in data["migration_warnings"]
        if w["severity"] == "info" and "pre/post-rulebase policy" in w["message"]
    ]
    assert len(info) == 1
    assert "> shared" not in info[0]


def test_device_group_no_ancestors_keeps_shared_and_self_rules(monkeypatch, tmp_path):
    data = _cli_export(
        monkeypatch, tmp_path, PANORAMA_FULL,
        "--device-group", "LeafDG", "--no-ancestors",
    )
    for policy_key, suffix, _ in ALL_POLICY_SPECS:
        assert [(r["name"], r["rulebase"]) for r in data["policy"][policy_key]] == [
            (f"shared-pre-{suffix}", "pre"),
            (f"leaf-pre-{suffix}", "pre"),
            (f"leaf-post-{suffix}", "post"),
            (f"shared-post-{suffix}", "post"),
        ]


def test_device_group_no_ancestors_no_shared_exports_single_folder_slice(
    monkeypatch, tmp_path
):
    """Per-folder hierarchical SCM migration slice: only the DG's own objects + rules."""
    data = _cli_export(
        monkeypatch, tmp_path, PANORAMA_FULL,
        "--device-group", "LeafDG", "--no-ancestors", "--no-shared",
    )
    assert [a["name"] for a in data["objects"]["addresses"]] == [
        "leaf-addr", "shadowed-addr"
    ]
    for policy_key, suffix, _ in ALL_POLICY_SPECS:
        assert [(r["name"], r["rulebase"]) for r in data["policy"][policy_key]] == [
            (f"leaf-pre-{suffix}", "pre"),
            (f"leaf-post-{suffix}", "post"),
        ]


# ── Duplicate rule names across scopes & across pre/post ──────────────────────

DUPLICATE_RULES_XML = """
<config version="11.1.0">
  <shared>
    <pre-rulebase><security><rules>
      <entry name="shared-only-pre"><action>allow</action></entry>
      <entry name="dup-pre"><action>deny</action><description>from-shared</description></entry>
      <entry name="same-across-rb"><action>allow</action><description>pre-shared</description></entry>
    </rules></security></pre-rulebase>
    <post-rulebase><security><rules>
      <entry name="dup-post"><action>deny</action><description>from-shared</description></entry>
      <entry name="shared-only-post"><action>drop</action></entry>
    </rules></security></post-rulebase>
  </shared>
  <devices><entry name="localhost.localdomain"><device-group>
    <entry name="Parent">
      <pre-rulebase><security><rules>
        <entry name="dup-pre"><action>allow</action><description>from-parent</description></entry>
      </rules></security></pre-rulebase>
      <post-rulebase><security><rules>
        <entry name="dup-post"><action>allow</action><description>from-parent</description></entry>
      </rules></security></post-rulebase>
    </entry>
    <entry name="Child">
      <parent-dg>Parent</parent-dg>
      <pre-rulebase><security><rules>
        <entry name="dup-pre"><action>allow</action><description>from-child</description></entry>
        <entry name="child-only-pre"><action>allow</action></entry>
      </rules></security></pre-rulebase>
      <post-rulebase><security><rules>
        <entry name="same-across-rb"><action>deny</action><description>post-child</description></entry>
        <entry name="dup-post"><action>allow</action><description>from-child</description></entry>
      </rules></security></post-rulebase>
    </entry>
  </device-group></entry></devices>
</config>
"""


def test_duplicate_rule_name_across_scopes_child_wins_with_warning(
    monkeypatch, tmp_path
):
    data = _cli_export(monkeypatch, tmp_path, DUPLICATE_RULES_XML, "--device-group", "Child")
    sec = data["policy"]["security_rules"]

    # Pre-rulebase: shared-only-pre, same-across-rb (from shared), dup-pre (Child won), child-only-pre
    pre = [r for r in sec if r["rulebase"] == "pre"]
    assert [r["name"] for r in pre] == [
        "shared-only-pre", "same-across-rb", "dup-pre", "child-only-pre",
    ]
    assert next(r for r in pre if r["name"] == "dup-pre")["description"] == "from-child"

    # Post-rulebase: same-across-rb (Child), dup-post (Child won), shared-only-post
    post = [r for r in sec if r["rulebase"] == "post"]
    assert [r["name"] for r in post] == [
        "same-across-rb", "dup-post", "shared-only-post",
    ]
    assert next(r for r in post if r["name"] == "dup-post")["description"] == "from-child"

    # Same name across pre vs post stays distinct (one pre, one post)
    assert next(r for r in pre if r["name"] == "same-across-rb")["description"] == "pre-shared"
    assert next(r for r in post if r["name"] == "same-across-rb")["description"] == "post-child"

    # Warnings emitted for both pre and post duplicate rule names
    warns = [
        w["message"] for w in data["migration_warnings"]
        if w["severity"] == "warn" and "Duplicate security rule" in w["message"]
    ]
    assert len(warns) == 2
    assert any("'dup-pre' in pre-rulebase" in m and "'Child'" in m for m in warns)
    assert any("'dup-post' in post-rulebase" in m and "'Child'" in m for m in warns)


# ── Name normalization & firewall regression ──────────────────────────────────

def test_normalize_names_preserves_rulebase_field_and_rewrites_panorama_rules(
    monkeypatch, tmp_path
):
    xml = """
    <config version="11.1.0">
      <shared>
        <address>
          <entry name="web_"><ip-netmask>10.9.0.1/32</ip-netmask></entry>
        </address>
        <pre-rulebase><security><rules>
          <entry name="allow-web_">
            <source><member>web_</member></source>
            <action>allow</action>
          </entry>
        </rules></security></pre-rulebase>
        <post-rulebase><security><rules>
          <entry name="deny-all_">
            <destination><member>web_</member></destination>
            <action>deny</action>
          </entry>
        </rules></security></post-rulebase>
      </shared>
      <devices><entry name="localhost.localdomain"><device-group>
        <entry name="DG1"/>
      </device-group></entry></devices>
    </config>
    """
    data = _cli_export(
        monkeypatch, tmp_path, xml, "--device-group", "DG1", "--normalize-names"
    )
    assert [a["name"] for a in data["objects"]["addresses"]] == ["web"]
    sec = data["policy"]["security_rules"]
    assert sec[0]["name"] == "allow-web"
    assert sec[0]["source"] == ["web"]
    assert sec[0]["rulebase"] == "pre"
    assert sec[1]["name"] == "deny-all"
    assert sec[1]["destination"] == ["web"]
    assert sec[1]["rulebase"] == "post"


def test_firewall_vsys_ignores_shared_pre_post_and_omits_rulebase_key():
    xml = ET.fromstring("""
    <config version="11.1.0">
      <shared>
        <pre-rulebase><security><rules>
          <entry name="shared-pre"><action>allow</action></entry>
        </rules></security></pre-rulebase>
      </shared>
      <devices><entry name="localhost.localdomain"><vsys>
        <entry name="vsys1">
          <rulebase><security><rules>
            <entry name="fw-rule"><action>allow</action></entry>
          </rules></security></rulebase>
        </entry>
      </vsys></entry></devices>
    </config>
    """)
    vsys_root = xml.find("devices/entry/vsys/entry")
    shared_root = xml.find("shared")
    data = build_export(xml, vsys_root, shared_root, None, "fw.xml", "vsys1")
    assert data["meta"]["vsys"] == "vsys1"
    assert data["policy"]["security_rules"] == [{
        "name": "fw-rule",
        "action": "allow",
        "source_zone": ["any"],
        "destination_zone": ["any"],
        "source": ["any"],
        "destination": ["any"],
        "application": ["any"],
        "service": ["application-default"],
        "category": ["any"],
        "source_user": ["any"],
    }]


def test_write_export_stderr_reports_objects_plus_policy_and_pre_post_counts(
    monkeypatch, tmp_path, capsys
):
    data = _cli_export(monkeypatch, tmp_path, PANORAMA_FULL, "--device-group", "LeafDG")
    err = capsys.readouterr().err
    assert "OBJECTS + POLICY" in err
    assert "8 app_override_rules" in err
    assert "(32 pre, 32 post)" in err
    # Verify write_export directly as well
    out2 = tmp_path / "out2.json"
    write_export(data, str(out2))
    err2 = capsys.readouterr().err
    assert "OBJECTS + POLICY" in err2
    assert "8 app_override_rules" in err2
    assert "(32 pre, 32 post)" in err2


def test_shared_unexported_rulebase_containers_reported_in_bare_and_dg_exports(
    monkeypatch, tmp_path
):
    xml = """
    <config version="11.1.0">
      <shared>
        <pre-rulebase>
          <security><rules><entry name="s-pre"><action>allow</action></entry></rules></security>
          <tunnel-inspect><rules><entry name="tun1"/></rules></tunnel-inspect>
        </pre-rulebase>
        <post-rulebase>
          <default-security-rules><rules><entry name="intrazone-default"/></rules></default-security-rules>
        </post-rulebase>
      </shared>
      <devices><entry name="localhost.localdomain"><device-group>
        <entry name="DG1"/>
      </device-group></entry></devices>
    </config>
    """
    bare = _cli_export(monkeypatch, tmp_path, xml)
    bare_msgs = [
        w["message"] for w in bare["migration_warnings"]
        if w["severity"] == "info" and w["object_path"] == "meta/shared"
        and "not exported" in w["message"]
    ]
    assert len(bare_msgs) == 1
    assert "shared/pre-rulebase/tunnel-inspect" in bare_msgs[0]
    assert "shared/post-rulebase/default-security-rules" in bare_msgs[0]

    dg = _cli_export(monkeypatch, tmp_path, xml, "--device-group", "DG1", "--force")
    dg_msgs = [
        w["message"] for w in dg["migration_warnings"]
        if w["severity"] == "info" and "but not exported" in w["message"]
    ]
    assert len(dg_msgs) == 1
    assert "shared/pre-rulebase/tunnel-inspect" in dg_msgs[0]
    assert "shared/post-rulebase/default-security-rules" in dg_msgs[0]

    dg_no_shared = _cli_export(
        monkeypatch, tmp_path, xml, "--device-group", "DG1", "--no-shared", "--force"
    )
    assert not any(
        "shared/pre-rulebase" in w["message"] or "shared/post-rulebase" in w["message"]
        for w in dg_no_shared["migration_warnings"]
    )


def test_response_wrapped_bare_panorama_exports_shared_rules_and_dg_info(
    monkeypatch, tmp_path
):
    wrapped = f"<response><result>{PANORAMA_FULL}</result></response>"
    data = _cli_export(monkeypatch, tmp_path, wrapped)
    assert data["meta"]["vsys"] is None
    assert [(r["name"], r["rulebase"]) for r in data["policy"]["security_rules"]] == [
        ("shared-pre-sec", "pre"),
        ("shared-post-sec", "post"),
    ]
    shared_infos = [
        w for w in data["migration_warnings"]
        if w["severity"] == "info" and w["object_path"] == "meta/shared"
    ]
    assert len(shared_infos) == 1
    assert "LeafDG" in shared_infos[0]["message"]
