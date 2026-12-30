"""Regression tests for XML hardening and size limits in panparser.load_config.

Guards against XML entity-expansion DoS (CWE-776 / CWE-400):
- DTD and entity declarations (billion laughs, quadratic/small internal
  entities, external entity declarations) are rejected immediately before
  any entity expansion occurs.
- Config files exceeding ``panparser.MAX_CONFIG_BYTES`` (both regular files
  and non-regular streams such as ``/dev/zero``) are rejected with a clean
  one-line error on stderr and exit code 1.
- Normal PAN-OS XML configs (including predefined XML entities and numeric
  character references) parse identically for both the CLI and TUI.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from textual.widgets import DataTable

import panparser
import tui
from sample_config import SAMPLE_CONFIG_XML
from viewer_harness import run_app_test

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_module(module: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=REPO_ROOT,
        capture_output=True,
        timeout=30,
    )


def test_nested_internal_entity_expansion_rejected(tmp_path, capsys):
    """Small nested DTD entities (well below expat's 8 MiB threshold) must be rejected."""
    payload = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE config [\n'
        '  <!ENTITY a "AAAAAAAAAA">\n'
        '  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">\n'
        '  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">\n'
        ']>\n'
        '<config><devices><entry name="&c;"/></devices></config>\n'
    )
    cfg = tmp_path / "nested-entity.xml"
    cfg.write_text(payload, encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        panparser.load_config(str(cfg))

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: XML parse error:")
    assert "DOCTYPE" in err
    assert len(err.splitlines()) == 1
    assert "Traceback" not in err


def test_billion_laughs_rejected_fast_before_expansion(tmp_path, capsys):
    """Classic billion-laughs XML bomb is rejected immediately on DOCTYPE."""
    payload = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE lolz [\n'
        '  <!ENTITY lol "lol">\n'
        '  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        '  <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">\n'
        '  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">\n'
        '  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">\n'
        '  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">\n'
        '  <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">\n'
        '  <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">\n'
        '  <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">\n'
        '  <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">\n'
        ']>\n'
        '<config>&lol9;</config>\n'
    )
    cfg = tmp_path / "billion-laughs.xml"
    cfg.write_text(payload, encoding="utf-8")

    t0 = time.monotonic()
    with pytest.raises(SystemExit) as exc:
        panparser.load_config(str(cfg))
    elapsed = time.monotonic() - t0

    assert exc.value.code == 1
    assert elapsed < 2.0
    err = capsys.readouterr().err
    assert err.startswith("Error: XML parse error:")
    assert "DOCTYPE" in err
    assert len(err.splitlines()) == 1
    assert "Traceback" not in err


def test_external_entity_declaration_rejected(tmp_path, capsys):
    """External entity (XXE) declarations are rejected cleanly."""
    payload = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE config [\n'
        '  <!ENTITY xxe SYSTEM "file:///etc/passwd">\n'
        ']>\n'
        '<config>&xxe;</config>\n'
    )
    cfg = tmp_path / "xxe.xml"
    cfg.write_text(payload, encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        panparser.load_config(str(cfg))

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: XML parse error:")
    assert "DOCTYPE" in err
    assert len(err.splitlines()) == 1
    assert "Traceback" not in err


def test_tui_and_cli_subprocesses_reject_dtd_bomb(tmp_path):
    """Both CLI and TUI entry points reject DTD configs cleanly with exit 1."""
    cfg = tmp_path / "bomb.xml"
    cfg.write_text(
        '<!DOCTYPE config [<!ENTITY a "x">]><config>&a;</config>\n',
        encoding="utf-8",
    )

    for module, extra in (("panparser", ("--no-color",)), ("tui", ())):
        proc = _run_module(module, str(cfg), *extra)
        assert proc.returncode == 1
        stderr = proc.stderr.decode()
        assert stderr.startswith("Error: XML parse error:")
        assert "DOCTYPE" in stderr
        assert len(stderr.splitlines()) == 1
        assert "Traceback" not in stderr


def test_config_exceeding_size_limit_rejected(tmp_path, monkeypatch, capsys):
    """A regular file larger than MAX_CONFIG_BYTES is rejected with exit 1."""
    monkeypatch.setattr(panparser, "MAX_CONFIG_BYTES", 256)
    cfg = tmp_path / "too-big.xml"
    cfg.write_text(f"<config>{'x' * 300}</config>", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        panparser.load_config(str(cfg))

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("Error:")
    assert str(cfg) in err
    assert "256" in err
    assert len(err.splitlines()) == 1
    assert "Traceback" not in err


def test_config_at_exact_size_limit_accepted(tmp_path, monkeypatch):
    """A valid config whose byte length equals MAX_CONFIG_BYTES is accepted."""
    content = b'<config version="10.2.0"><devices/></config>'
    monkeypatch.setattr(panparser, "MAX_CONFIG_BYTES", len(content))
    cfg = tmp_path / "exact.xml"
    cfg.write_bytes(content)

    root = panparser.load_config(str(cfg))
    assert root.tag == "config"
    assert root.get("version") == "10.2.0"


def test_oversized_sparse_config_rejected_by_cli_and_tui(tmp_path):
    """Default MAX_CONFIG_BYTES rejects an oversized file via CLI and TUI."""
    cfg = tmp_path / "huge.xml"
    with open(cfg, "wb") as fh:
        fh.truncate(panparser.MAX_CONFIG_BYTES + 1)

    for module, extra in (("panparser", ("--no-color",)), ("tui", ())):
        proc = _run_module(module, str(cfg), *extra)
        assert proc.returncode == 1
        stderr = proc.stderr.decode()
        assert stderr.startswith("Error:")
        assert str(cfg) in stderr
        assert len(stderr.splitlines()) == 1
        assert "Traceback" not in stderr


@pytest.mark.skipif(
    not Path("/dev/zero").exists(),
    reason="/dev/zero unavailable on this platform",
)
def test_streaming_size_limit_rejects_unbounded_device(monkeypatch, capsys):
    """Non-regular streams (st_size == 0) are still bounded while reading."""
    monkeypatch.setattr(panparser, "MAX_CONFIG_BYTES", 4096)

    with pytest.raises(SystemExit) as exc:
        panparser.load_config("/dev/zero")

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("Error:")
    assert "/dev/zero" in err
    assert len(err.splitlines()) == 1
    assert "Traceback" not in err


def test_malformed_xml_clean_error(tmp_path, capsys):
    """Malformed XML still produces a clean one-line parse error."""
    cfg = tmp_path / "broken.xml"
    cfg.write_text("<config><unclosed></config>", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        panparser.load_config(str(cfg))

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: XML parse error:")
    assert len(err.splitlines()) == 1
    assert "Traceback" not in err


def test_normal_panos_config_parses_identically_for_cli_and_tui(tmp_path):
    """Normal PAN-OS XML (with predefined entities) works identically in CLI & TUI."""
    # Inject predefined XML entities and numeric char refs into a description
    xml_text = SAMPLE_CONFIG_XML.replace(
        "<description>web server</description>",
        "<description>a &amp; b &lt;c&gt; &quot;1&quot; &apos;ok&apos;&#32;!</description>",
    )
    assert "&amp;" in xml_text
    cfg = tmp_path / "running-config.xml"
    cfg.write_text(xml_text, encoding="utf-8")

    loaded = panparser.load_config(str(cfg))
    expected = ET.fromstring(xml_text)
    assert ET.tostring(loaded, encoding="unicode") == ET.tostring(
        expected, encoding="unicode"
    )

    # CLI subprocess succeeds and renders expected address objects
    proc = subprocess.run(
        [sys.executable, "-m", "panparser", str(cfg), "-s", "addresses", "--no-color"],
        cwd=REPO_ROOT,
        capture_output=True,
        timeout=30,
        env={**os.environ, "COLUMNS": "200"},
    )
    assert proc.returncode == 0
    stdout = proc.stdout.decode()
    assert "host-web" in stdout
    assert "a & b <c> \"1\" 'ok' !" in stdout

    # TUI consumes the load_config root identically
    vsys_root, shared_root, network_root = panparser.find_roots(
        loaded, "vsys1", include_shared=True
    )

    def _app_factory():
        return tui.PanosViewerApp(
            vsys_root, shared_root, network_root, str(cfg), "vsys1"
        )

    async def body(app, pilot):
        await pilot.pause()
        dt = app.query_one("#dt-addresses", DataTable)
        assert dt.row_count == 6

    run_app_test(_app_factory, body)
