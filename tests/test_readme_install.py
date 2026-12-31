"""Regression tests for issues #71 and #77: README must agree with the repo.

The README's install instructions and Project Layout tree are a contract with
the repo root (#71): an editable install is only valid if packaging metadata
exists, the documented dependency install must reference a real requirements
file, and every root-level entry in the layout tree must actually exist.

Every `python3 -m <module>` invocation example is likewise a contract with
that module's entry point (#77): the module must exist, be runnable via -m
(a `__name__ == "__main__"` guard), and accept every long flag the example
shows. Checked statically via AST so the guard needs no runtime deps.

Extended for issue #82: the documented contributor testing recipe (SDK pin,
pytest command) must match CI, and the documented Python floor must be covered
by the CI matrix.

Extended for issue #138: the Project Layout contract is now checked in both
directions — every listed entry must exist AND every tracked depth-1 repo entry
must be listed, so an omitted root entry (e.g. LICENSE) fails CI.
"""
import ast
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
TESTS_YML = ROOT / ".github" / "workflows" / "tests.yml"


def test_install_instructions_match_repo():
    if "pip install -e ." in README:
        assert any(
            (ROOT / name).exists()
            for name in ("pyproject.toml", "setup.py", "setup.cfg")
        ), "README documents 'pip install -e .' but the repo has no packaging metadata"
    assert "pip install -r requirements.txt" in README, (
        "README must install runtime deps via requirements.txt"
    )
    assert (ROOT / "requirements.txt").exists()


def _project_layout_root_entries() -> list[str]:
    """Depth-1 entries listed in the README's Project Layout tree."""
    block = README.split("## Project Layout", 1)[1].split("```")[1]
    entries = []
    for line in block.splitlines():
        # Depth-1 tree entries only (nested lines start with '│').
        if line.startswith(("├── ", "└── ")):
            name = line[4:].split("#", 1)[0].strip().rstrip("/")
            if name and name != "…":
                entries.append(name)
    return entries


def _tracked_root_entries() -> set[str]:
    """Depth-1 entries tracked in git at the repo root."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        pytest.skip("git is unavailable; cannot enumerate tracked root entries")
    if result.returncode != 0:
        pytest.skip(f"git ls-files failed: {result.stderr.strip()}")
    return {path.split("/", 1)[0] for path in result.stdout.split("\0") if path}


def test_project_layout_root_entries_exist():
    entries = _project_layout_root_entries()
    assert entries, "expected root-level entries in the Project Layout tree"
    for name in entries:
        assert (ROOT / name).exists(), (
            f"README Project Layout lists '{name}' but it does not exist in the repo root"
        )


def test_project_layout_lists_all_tracked_root_entries():
    """#138: the reverse direction — every tracked root entry is in the tree."""
    entries = set(_project_layout_root_entries())
    tracked = _tracked_root_entries()
    missing = sorted(tracked - entries)
    assert not missing, (
        f"repo root has tracked entries missing from README Project Layout: {missing}"
    )


def test_documented_test_recipe_matches_ci():
    """#82: the README's SDK pin and pytest command must match CI."""
    ci = TESTS_YML.read_text(encoding="utf-8")
    doc_pin = re.search(r"pan-scm-sdk==([\w.]+)", README)
    assert doc_pin, "README must document the pinned pan-scm-sdk install"
    lockfiles = re.findall(r"-r\s+(\.github/requirements-[\w-]+\.txt)", ci)
    assert lockfiles, "tests.yml must install dependencies from CI lockfiles"
    for rel_path in lockfiles:
        lock_text = (ROOT / rel_path).read_text(encoding="utf-8")
        ci_pin = re.search(r"^pan-scm-sdk==([\w.]+)", lock_text, re.MULTILINE)
        assert ci_pin, f"{rel_path} must install a pinned pan-scm-sdk"
        assert doc_pin.group(1) == ci_pin.group(1), (
            f"README documents pan-scm-sdk=={doc_pin.group(1)} but {rel_path} pins "
            f"pan-scm-sdk=={ci_pin.group(1)} — keep the pin in sync"
        )
    assert "python -m pytest tests/ -rs" in ci, "tests.yml must run pytest with -rs"
    assert "python -m pytest tests/ -rs" in README, (
        "README must document the same pytest command CI runs"
    )


def test_makefile_and_pytest_ini_documented():
    """Repo-native check entrypoints exist and match README documentation."""
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    pytest_ini = (ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert re.search(r"^test:", makefile, re.MULTILINE), (
        "Makefile must define a 'test:' target"
    )
    assert ".venv/bin/pytest" in makefile, (
        "Makefile must invoke .venv/bin/pytest when present"
    )
    assert "[pytest]" in pytest_ini and "testpaths = tests" in pytest_ini, (
        "pytest.ini must configure testpaths = tests"
    )
    assert "make test" in README, (
        "README must document the 'make test' target"
    )


def test_documented_python_floor_covered_by_ci_matrix():
    """#82: the README's 'Python X.Y+' floor must be a leg of the CI matrix."""
    floor = re.search(r"Python (\d+\.\d+)\+", README)
    assert floor, "README must state a minimum Python version"
    ci = TESTS_YML.read_text(encoding="utf-8")
    matrix = re.search(r"python-version:\s*\[([^\]]*)\]", ci)
    assert matrix, "tests.yml must run a python-version matrix guarding the floor"
    versions = re.findall(r"[\"'](\d+\.\d+)[\"']", matrix.group(1))
    assert floor.group(1) in versions, (
        f"README claims Python {floor.group(1)}+ but the CI matrix {versions} "
        f"does not test the floor"
    )


def test_readme_ci_python_versions_match_matrix():
    """#100: the README's enumerated CI legs must equal the workflow matrix.

    The floor test above only pins the lower bound; an open-ended '3.10+'
    claim drifts silently when new interpreters ship (or when one side is
    edited alone). Both directions are guarded here.
    """
    ci = TESTS_YML.read_text(encoding="utf-8")
    matrix = re.search(r"python-version:\s*\[([^\]]*)\]", ci)
    assert matrix, "tests.yml must run a python-version matrix"
    ci_versions = set(re.findall(r"[\"'](\d+\.\d+)[\"']", matrix.group(1)))
    sentence = re.search(r"CI runs the suite on Python (.*?), guarding", README, re.DOTALL)
    assert sentence, "README must enumerate the CI matrix in Development / Running the tests"
    doc_versions = set(re.findall(r"\d+\.\d+", sentence.group(1)))
    assert doc_versions == ci_versions, (
        f"README lists CI legs {sorted(doc_versions)} but tests.yml runs "
        f"{sorted(ci_versions)} — keep the claim and the guard in sync"
    )


def test_readme_known_limitations_names_email_server_profiles():
    """#125: the Known Limitations section must name the email family.

    Email server profiles are exported with MIGRATION-PLACEHOLDER-SECRET
    (the SMTP auth password is encrypted in PAN-OS XML and cannot be
    recovered) and pan-scm-sdk 0.14.0 has no EmailServerProfile model, so
    exported profiles cannot be pushed to SCM — the writer emits a runtime
    migration warning when they are present. That limitation is only
    discoverable at runtime unless the README documents it, so the Known
    Limitations section must name the email family. A future export-surface
    addition that emits a "recreate manually" warning without a docs entry
    fails CI here.
    """
    # Known Limitations block: everything after the section header up to the
    # next top-level heading. Anchor on a newline so `### ` subsections are
    # not mistaken for the `## `-level boundary (the trailing `---` separator
    # / Development section).
    tail = README.split("## Known Limitations", 1)[1]
    section = tail.split("\n## ", 1)[0]
    assert re.search(r"### Email Server Profiles", section), (
        "README Known Limitations must document the email server profile "
        "limitation (MIGRATION-PLACEHOLDER-SECRET, no SCM model to push into)"
    )
    assert "MIGRATION-PLACEHOLDER-SECRET" in section, (
        "README Known Limitations email entry must name the "
        "MIGRATION-PLACEHOLDER-SECRET placeholder"
    )


def test_readme_known_limitations_names_ipv6_redist_profiles():
    """#141: the Known Limitations section must document IPv6 redist profiles."""
    tail = README.split("## Known Limitations", 1)[1]
    section = tail.split("\n## ", 1)[0]
    assert re.search(r"### IPv6 BGP Redistribution Profiles", section), (
        "README Known Limitations must document the IPv6 redist-profile "
        "limitation (bgp.redist_profiles_ipv6, no SCM model to push into)"
    )
    assert "bgp.redist_profiles_ipv6" in section, (
        "README Known Limitations IPv6 redist entry must name the "
        "bgp.redist_profiles_ipv6 export field"
    )


def _module_source(module: str) -> Path | None:
    """Repo-local source file for a dotted module name, if it exists."""
    rel = module.replace(".", "/")
    for candidate in (ROOT / f"{rel}.py", ROOT / rel / "__init__.py"):
        if candidate.exists():
            return candidate
    return None


def _long_flags_accepted(source: Path) -> set[str]:
    """Long options registered via parser.add_argument(...) — static AST read."""
    flags = set()
    for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
        ):
            for arg in node.args:
                if (
                    isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str)
                    and arg.value.startswith("--")
                ):
                    flags.add(arg.value)
    return flags


def _has_main_guard(source: Path) -> bool:
    """True if the module has an `if __name__ == "__main__":` block (-m runnable)."""
    for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            left = node.test.left
            if (
                isinstance(left, ast.Name)
                and left.id == "__name__"
                and any(
                    isinstance(c, ast.Constant) and c.value == "__main__"
                    for c in node.test.comparators
                )
            ):
                return True
    return False


def test_readme_module_examples_are_valid_entry_points():
    examples = re.findall(r"^python3 -m [\w.]+[^\n]*", README, re.MULTILINE)
    assert examples, "expected 'python3 -m <module>' examples in the README"
    for line in examples:
        module = line.split()[2]
        source = _module_source(module)
        if source is None:
            # Stdlib modules (e.g. `python3 -m venv`) have no repo parser to
            # check; existence is the whole contract for them.
            assert module.split(".")[0] in sys.stdlib_module_names, (
                f"README example {line!r} references module '{module}' which "
                "exists neither in the repo nor in the stdlib"
            )
            continue
        assert _has_main_guard(source), (
            f"README documents {line!r} but {source.name} has no "
            "'if __name__ == \"__main__\"' guard — `python3 -m {module}` would not run it"
        )
        # Left boundary excludes word chars/hyphens (not just non-whitespace)
        # so bracketed synopsis flags like `[--vsys VSYS]` are checked too.
        shown = set(re.findall(r"(?<![\w-])--[A-Za-z][\w-]*", line))
        accepted = _long_flags_accepted(source)
        unknown = shown - accepted
        assert not unknown, (
            f"README example {line!r} shows flag(s) {sorted(unknown)} that "
            f"{module}'s parser does not accept (accepts: {sorted(accepted)})"
        )
