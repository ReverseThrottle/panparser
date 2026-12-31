"""Regression tests for terminal control-character sanitization in write_export().

XML 1.0 permits TAB (U+0009), LF (U+000A), CR (U+000D), DEL (U+007F),
C1 controls (U+0080-U+009F, e.g. CSI U+009B / OSC U+009D), Unicode bidi/format
characters (category Cf, e.g. U+202E), and Unicode line/paragraph separators
(U+2028/U+2029).  write_export() must neutralize control and format characters
before printing XML-derived values to stderr while leaving the written JSON
export intact and keeping ordinary configs' stderr summaries identical.
"""
from __future__ import annotations

import json
import subprocess
import sys
import unicodedata
import xml.etree.ElementTree as ET
from pathlib import Path

from export.writer import build_export, write_export
from parsers._devicegroup import resolve_device_group

REPO_ROOT = Path(__file__).resolve().parent.parent

_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _assert_no_raw_terminal_controls(stderr: str) -> None:
    """Assert that every line of stderr contains zero raw control/format chars."""
    for lineno, line in enumerate(stderr.splitlines(), start=1):
        bad = [
            (ch, f"U+{ord(ch):04X}", unicodedata.category(ch))
            for ch in line
            if unicodedata.category(ch) in _FORBIDDEN_CATEGORIES
        ]
        assert not bad, f"Line {lineno} leaked raw terminal control/format chars: {bad!r}\nLine: {line!r}"
    # Also ensure no carriage return survived (splitlines() splits on \r, \u2028, \u2029, \x85).
    for ch in stderr:
        if ch == "\n":
            continue
        assert unicodedata.category(ch) not in _FORBIDDEN_CATEGORIES, (
            f"stderr leaked raw char U+{ord(ch):04X} ({unicodedata.category(ch)})"
        )


def _build_malicious_config_xml() -> str:
    return (
        '<config version="11.1.0&#13;&#10;&#155;2J&#x202E;v">'
        "<devices><entry name=\"localhost.localdomain\">"
        "<deviceconfig>"
        "<system>"
        "<hostname>fw1&#13;&#10;SPOOFED&#155;31m&#157;0;title&#127;&#9;&#x202E;rev&#x2028;sep</hostname>"
        "</system>"
        "<high-availability>"
        "<enabled>yes</enabled>"
        "<group>"
        "<group-id>grp&#13;&#10;&#155;1A</group-id>"
        "<mode><active-passive/></mode>"
        "<peer-ip>10.0.0.2&#13;&#10;&#157;0;pwn&#156;&#x202E;ip</peer-ip>"
        "</group>"
        "</high-availability>"
        "</deviceconfig>"
        "<vsys><entry name=\"vsys1\"/></vsys>"
        "</entry></devices></config>"
    )


def test_hostname_and_version_controls_escaped_on_stderr_and_preserved_in_json(tmp_path, capsys):
    root = ET.fromstring(_build_malicious_config_xml())
    vsys = root.find(".//vsys/entry")
    data = build_export(root, vsys, None, None, "malicious.xml", "vsys1")

    expected_hostname = "fw1\r\nSPOOFED\x9b31m\x9d0;title\x7f\t\u202erev\u2028sep"
    expected_version = "11.1.0\r\n\x9b2J\u202ev"
    assert data["meta"]["hostname"] == expected_hostname
    assert data["meta"]["sw_version"] == expected_version

    out = tmp_path / "out.json"
    write_export(data, str(out))

    # Written JSON must preserve the original XML-derived meta values unchanged.
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["meta"]["hostname"] == expected_hostname
    assert written["meta"]["sw_version"] == expected_version

    err = capsys.readouterr().err
    _assert_no_raw_terminal_controls(err)

    banner = err.splitlines()[0]
    assert banner.startswith(f"Exported to {out}  [")
    assert banner.endswith("]")
    assert r"\r\nSPOOFED\x9b31m\x9d0;title\x7f\t\u202erev\u2028sep" in banner
    assert r"PAN-OS 11.1.0\r\n\x9b2J\u202ev]" in banner


def test_ha_fields_controls_escaped_on_stderr_and_preserved_in_json(tmp_path, capsys):
    root = ET.fromstring(_build_malicious_config_xml())
    vsys = root.find(".//vsys/entry")
    data = build_export(root, vsys, None, None, "malicious.xml", "vsys1")

    out = tmp_path / "ha.json"
    write_export(data, str(out))

    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["high_availability"]["group_id"] == "grp\r\n\x9b1A"
    assert written["high_availability"]["peer_ip"] == "10.0.0.2\r\n\x9d0;pwn\x9c\u202eip"

    err = capsys.readouterr().err
    _assert_no_raw_terminal_controls(err)

    ha_lines = [line for line in err.splitlines() if line.startswith("  ha      :")]
    assert len(ha_lines) == 1
    assert r"group grp\r\n\x9b1A" in ha_lines[0]
    assert r"peer 10.0.0.2\r\n\x9d0;pwn\x9c\u202eip" in ha_lines[0]


def test_device_group_and_chain_controls_escaped_on_stderr_and_preserved_in_json(tmp_path, capsys):
    dg_xml = (
        '<config version="11.0.0">'
        "<devices><entry name=\"localhost.localdomain\">"
        "<device-group>"
        '<entry name="RootDG&#13;&#10;&#155;31m"/>'
        '<entry name="ChildDG&#9;&#x202E;spoof">'
        "<parent-dg>RootDG&#13;&#10;&#155;31m</parent-dg>"
        "</entry>"
        "</device-group>"
        "</entry></devices></config>"
    )
    root = ET.fromstring(dg_xml)
    scope = resolve_device_group(root, "ChildDG\t\u202espoof", None, include_ancestors=True)
    data = build_export(
        root, scope.root, None, None, "panorama.xml", "vsys1", device_group=scope
    )

    out = tmp_path / "dg.json"
    write_export(data, str(out))

    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["meta"]["device_group"] == "ChildDG\t\u202espoof"
    assert written["meta"]["device_group_chain"] == [
        "ChildDG\t\u202espoof",
        "RootDG\r\n\x9b31m",
    ]

    err = capsys.readouterr().err
    _assert_no_raw_terminal_controls(err)

    scope_lines = [line for line in err.splitlines() if line.startswith("  scope   :")]
    assert len(scope_lines) == 1
    assert r"device group ChildDG\t\u202espoof" in scope_lines[0]
    assert r"(merged: ChildDG\t\u202espoof > RootDG\r\n\x9b31m > shared)" in scope_lines[0]


def test_direct_write_export_escapes_c0_esc_and_ha_mode(tmp_path, capsys):
    """Non-XML-1.0 C0 controls (ESC/BEL/NUL) and HA mode are also neutralized."""
    data = {
        "meta": {
            "hostname": "fw\x1b[31mred\x07\x00",
            "sw_version": "11.1\x1b]0;pwn\x07",
        },
        "high_availability": {
            "group_id": "1\x1b[2J",
            "mode": "active-passive\r\n\x1b[31m\u2029",
            "peer_ip": "10.0.0.2\x85next",
        },
    }
    out = tmp_path / "direct.json"
    write_export(data, str(out))

    written = json.loads(out.read_text(encoding="utf-8"))
    assert written == data

    err = capsys.readouterr().err
    _assert_no_raw_terminal_controls(err)
    assert r"fw\x1b[31mred\x07\x00" in err
    assert r"mode active-passive\r\n\x1b[31m\u2029" in err
    assert r"peer 10.0.0.2\x85next" in err


def test_cli_output_escapes_xml_controls_on_stderr_and_keeps_json(tmp_path):
    cfg = tmp_path / "malicious.xml"
    cfg.write_text(_build_malicious_config_xml(), encoding="utf-8")
    out = tmp_path / "cli-export.json"

    proc = subprocess.run(
        [sys.executable, "-m", "panparser", str(cfg), "--output", str(out)],
        cwd=REPO_ROOT,
        capture_output=True,
        timeout=60,
    )
    stderr = proc.stderr.decode("utf-8")
    assert proc.returncode == 0, stderr
    _assert_no_raw_terminal_controls(stderr)

    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["meta"]["hostname"] == "fw1\r\nSPOOFED\x9b31m\x9d0;title\x7f\t\u202erev\u2028sep"
    assert written["meta"]["sw_version"] == "11.1.0\r\n\x9b2J\u202ev"


def test_ordinary_config_summary_lines_unchanged(tmp_path, capsys):
    normal_xml = (
        '<config version="11.1.0">'
        '<devices><entry name="localhost.localdomain">'
        "<deviceconfig>"
        "<system><hostname>fw-ha-01</hostname></system>"
        "<high-availability>"
        "<enabled>yes</enabled>"
        "<group>"
        "<group-id>7</group-id>"
        "<mode><active-passive/></mode>"
        "<peer-ip>10.0.0.2</peer-ip>"
        "</group>"
        "</high-availability>"
        "</deviceconfig>"
        '<vsys><entry name="vsys1"/></vsys>'
        "</entry></devices></config>"
    )
    root = ET.fromstring(normal_xml)
    vsys = root.find(".//vsys/entry")
    data = build_export(root, vsys, None, None, "normal.xml", "vsys1")
    out = tmp_path / "normal.json"

    write_export(data, str(out))
    err_lines = capsys.readouterr().err.splitlines()

    assert err_lines[0] == f"Exported to {out}  [fw-ha-01  PAN-OS 11.1.0]"
    assert (
        "  ha      : group 7  mode active-passive  peer 10.0.0.2  "
        "(must be reconfigured manually — no SCM push path)"
    ) in err_lines
