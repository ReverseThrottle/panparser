"""Regression tests for symlink safety of the export destination (CWE-59/61).

``write_export`` must never open ``--output`` through a symlink. Previously
``open(path, 'w')`` followed an existing link and truncated its target before
the dump ran, and a *dangling* link even passed the caller's ``os.path.exists()``
overwrite guard, so a planted link redirected the export onto another writable
file with no ``--force`` needed. The export is now written to a fresh 0o600
sibling temp file and ``os.replace()``d into place, so the named path is swapped
atomically: a symlink there is replaced — never followed — and its target is
never created or truncated. Without ``--force``, an existing destination,
dangling link included (detected via ``lstat``), must raise FileExistsError.
"""
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from export.writer import write_export

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_config(path: Path) -> Path:
    """Write a minimal running-config with one address object."""
    path.write_text(
        '<config version="10.2.0"><devices>'
        '<entry name="localhost.localdomain"><vsys>'
        '<entry name="vsys1"><address>'
        '<entry name="host-00000"><ip-netmask>10.0.0.1/32</ip-netmask></entry>'
        "</address></entry>"
        "</vsys></entry></devices></config>"
    )
    return path


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "panparser", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        timeout=60,
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_existing_symlink_rejected_without_force_and_target_untouched(tmp_path):
    """A real link at the output path must not be followed; the target stays."""
    victim = tmp_path / "victim.json"
    victim.write_text('{"important": true}', encoding="utf-8")
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    with pytest.raises(FileExistsError):
        write_export({"meta": {}}, str(link), force=False)

    assert link.is_symlink()
    assert victim.read_text(encoding="utf-8") == '{"important": true}'


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_dangling_symlink_target_not_created_without_force(tmp_path):
    """A dangling link must not pass the overwrite guard nor create its target."""
    victim = tmp_path / "never-created.json"
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    with pytest.raises(FileExistsError):
        write_export({"meta": {}}, str(link), force=False)

    assert not victim.exists()
    assert link.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_force_replaces_symlink_with_regular_file_target_untouched(tmp_path):
    """--force swaps the link for the export file; the link target is untouched."""
    victim = tmp_path / "victim.json"
    victim.write_text('{"important": true}', encoding="utf-8")
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    write_export({"meta": {"hostname": "fw1"}}, str(link), force=True)

    assert not link.is_symlink()
    assert stat.S_ISREG(link.stat().st_mode)
    assert stat.S_IMODE(link.stat().st_mode) == 0o600
    assert victim.read_text(encoding="utf-8") == '{"important": true}'
    assert '"hostname": "fw1"' in link.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_force_dangling_link_replaced_export_at_named_path(tmp_path):
    """With --force a dangling link is replaced; its target is never created."""
    victim = tmp_path / "never-created.json"
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    write_export({"meta": {"hostname": "fw1"}}, str(link), force=True)

    assert not link.is_symlink()
    assert stat.S_ISREG(link.stat().st_mode)
    assert stat.S_IMODE(link.stat().st_mode) == 0o600
    assert not victim.exists()
    assert '"hostname": "fw1"' in link.read_text(encoding="utf-8")


def test_serialization_failure_leaves_previous_export_intact(tmp_path):
    """A mid-write failure must not truncate the file already on disk."""
    target = tmp_path / "out.json"
    write_export({"meta": {"hostname": "fw1"}}, str(target))
    previous = target.read_text(encoding="utf-8")

    class Boom:  # not JSON-serializable
        pass

    with pytest.raises(TypeError):
        write_export({"meta": {"hostname": "fw1"}, "boom": Boom()},
                     str(target), force=True)

    assert target.read_text(encoding="utf-8") == previous
    assert [p.name for p in tmp_path.iterdir()] == ["out.json"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_force_false_toctou_race_does_not_overwrite_planted_symlink(
    tmp_path, monkeypatch
):
    """If a symlink appears mid-write, force=False must fail atomically."""
    import export.writer as writer_mod

    victim = tmp_path / "never-created.json"
    out = tmp_path / "out.json"
    real_dump = writer_mod.json.dump

    def racing_dump(*args, **kwargs):
        out.symlink_to(victim)
        return real_dump(*args, **kwargs)

    monkeypatch.setattr(writer_mod.json, "dump", racing_dump)

    with pytest.raises(FileExistsError):
        write_export({"meta": {"hostname": "fw1"}}, str(out), force=False)

    assert out.is_symlink()
    assert not victim.exists()
    assert [p.name for p in tmp_path.iterdir()] == ["out.json"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_force_true_writability_probe_uses_nofollow_on_toctou_race(
    tmp_path, monkeypatch
):
    """If output_path flips to a symlink after lstat, force=True must not follow it."""
    import export.writer as writer_mod

    victim = tmp_path / "never-created.json"
    target = tmp_path / "out.json"
    target.write_text('{"old": true}', encoding="utf-8")
    real_lstat = writer_mod.os.lstat
    raced = False

    def racing_lstat(path, *args, **kwargs):
        nonlocal raced
        st = real_lstat(path, *args, **kwargs)
        if not raced and os.fspath(path) == str(target):
            raced = True
            target.unlink()
            target.symlink_to(victim)
        return st

    monkeypatch.setattr(writer_mod.os, "lstat", racing_lstat)

    write_export({"meta": {"hostname": "fw1"}}, str(target), force=True)

    assert not target.is_symlink()
    assert stat.S_ISREG(target.stat().st_mode)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert not victim.exists()
    assert '"hostname": "fw1"' in target.read_text(encoding="utf-8")


def test_write_export_directory_without_force_raises_is_a_directory(tmp_path):
    """A directory destination raises IsADirectoryError even with force=False."""
    directory = tmp_path / "somedir"
    directory.mkdir()

    with pytest.raises(IsADirectoryError):
        write_export({"meta": {}}, str(directory), force=False)

    assert list(directory.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_cli_symlink_to_directory_hits_overwrite_guard_and_force_replaces_link(
    tmp_path,
):
    """A symlink to a directory is a symlink, not a directory: guard advises --force,
    and --force replaces the link while leaving the target directory intact."""
    config = _write_config(tmp_path / "config.xml")
    real_dir = tmp_path / "real-dir"
    real_dir.mkdir()
    sentinel = real_dir / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")
    link = tmp_path / "out.json"
    link.symlink_to(real_dir)

    proc = _run_cli(str(config), "--output", str(link))
    stderr = proc.stderr.decode()
    assert proc.returncode == 1, stderr
    assert "already exists. Use --force to overwrite." in stderr
    assert link.is_symlink()

    proc_force = _run_cli(str(config), "--output", str(link), "--force")
    assert proc_force.returncode == 0, proc_force.stderr.decode()
    assert not link.is_symlink()
    assert stat.S_ISREG(link.stat().st_mode)
    assert stat.S_IMODE(link.stat().st_mode) == 0o600
    assert real_dir.is_dir()
    assert sentinel.read_text(encoding="utf-8") == "keep"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_cli_dangling_symlink_clean_error_target_not_created(tmp_path):
    """CLI: dangling link at --output → clean error, target never created."""
    config = _write_config(tmp_path / "config.xml")
    victim = tmp_path / "never-created.json"
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    proc = _run_cli(str(config), "--output", str(link))

    stderr = proc.stderr.decode()
    assert proc.returncode == 1, stderr
    assert stderr.startswith("Error:"), stderr
    assert len(stderr.splitlines()) == 1, stderr
    assert "Traceback" not in stderr, stderr
    assert not victim.exists()
    assert link.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_cli_force_dangling_symlink_export_at_named_path(tmp_path):
    """CLI: --force over a dangling link writes the export at the named path."""
    config = _write_config(tmp_path / "config.xml")
    victim = tmp_path / "never-created.json"
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    proc = _run_cli(str(config), "--output", str(link), "--force")

    assert proc.returncode == 0, proc.stderr.decode()
    assert not link.is_symlink()
    assert stat.S_ISREG(link.stat().st_mode)
    assert stat.S_IMODE(link.stat().st_mode) == 0o600
    assert not victim.exists()
    assert "host-00000" in link.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_cli_force_real_symlink_target_untouched(tmp_path):
    """CLI: --force over a real link replaces the link; target untouched."""
    config = _write_config(tmp_path / "config.xml")
    victim = tmp_path / "victim.json"
    victim.write_text('{"important": true}', encoding="utf-8")
    link = tmp_path / "out.json"
    link.symlink_to(victim)

    proc = _run_cli(str(config), "--output", str(link), "--force")

    assert proc.returncode == 0, proc.stderr.decode()
    assert not link.is_symlink()
    assert victim.read_text(encoding="utf-8") == '{"important": true}'
    assert "host-00000" in link.read_text(encoding="utf-8")