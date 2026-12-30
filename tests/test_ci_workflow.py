"""Security regression tests for GitHub Actions CI supply-chain hardening.

Guards `.github/workflows/tests.yml` and its hash-pinned lockfiles:
- Top-level least-privilege permissions (`contents: read`, no write scopes).
- All third-party actions pinned to full 40-hex-character commit SHAs.
- Every `actions/checkout` step disables `persist-credentials: false`.
- Every `pip install` in CI uses `--require-hashes -r <lockfile>` with no
  unpinned `pip install --upgrade pip` or unpinned package installs.
- Both CI lockfiles pin exact `==` versions with valid `sha256` hashes for
  every direct and transitive dependency, and stay in sync with
  `requirements.txt` declared minimums.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS_YML = ROOT / ".github" / "workflows" / "tests.yml"
REQUIREMENTS_TXT = ROOT / "requirements.txt"
CI_LOCKFILE = ROOT / ".github" / "requirements-ci.txt"
FLOORS_LOCKFILE = ROOT / ".github" / "requirements-floors.txt"

_SHA_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$"
)
_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9._+!-]+)$")
_HASH_RE = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
_FLOOR_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)>=([0-9]+(?:\.[0-9]+)*)$")


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _version_tuple(ver: str) -> tuple[int, ...]:
    return tuple(int(part) for part in ver.split("."))


def _strip_comment(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    return re.split(r"\s+#", line, maxsplit=1)[0]


def _parse_lockfile(path: Path) -> list[tuple[str, str, list[str]]]:
    """Parse a hash-pinned requirements lockfile into (norm_pkg, version, hashes)."""
    entries: list[tuple[str, str, list[str]]] = []
    logical_lines: list[str] = []
    buf = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        cleaned = _strip_comment(raw).strip()
        if not cleaned:
            if buf:
                logical_lines.append(buf)
                buf = ""
            continue
        if cleaned.endswith("\\"):
            buf = f"{buf} {cleaned[:-1].strip()}".strip()
        else:
            buf = f"{buf} {cleaned}".strip()
            logical_lines.append(buf)
            buf = ""
    if buf:
        logical_lines.append(buf)

    for line in logical_lines:
        assert not line.startswith("-"), (
            f"{path.name}: unexpected pip option line {line!r}; "
            "lockfile must contain only pinned packages with hashes"
        )
        parts = line.split(" --hash=")
        spec = parts[0].strip()
        hashes = [f"--hash={h.strip()}" for h in parts[1:]]
        assert hashes, f"{path.name}: requirement {spec!r} has no --hash=sha256 entries"
        for h in hashes:
            assert _HASH_RE.match(h), f"{path.name}: invalid hash {h!r} for {spec!r}"

        # Strip optional PEP 508 environment marker before validating pkg==ver.
        pkg_ver = spec.split(";", 1)[0].strip()
        m = _PIN_RE.match(pkg_ver)
        assert m, (
            f"{path.name}: requirement {spec!r} is not pinned to an exact version (==)"
        )
        entries.append((_norm_pkg(m.group(1)), m.group(2), hashes))

    return entries


def test_workflow_declares_least_privilege_permissions():
    lines = TESTS_YML.read_text(encoding="utf-8").splitlines()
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
        f"tests.yml must declare top-level 'permissions: contents: read' only; got {perms!r}"
    )

    # Guard against any job-level permission escalation (write / write-all / read-all).
    non_comment = "\n".join(_strip_comment(line) for line in lines)
    assert not re.search(
        r"^\s*(?:permissions:\s*(?:write-all|read-all)|[\w-]+:\s*write)\b",
        non_comment,
        re.MULTILINE,
    ), "tests.yml must not grant write or *-all GITHUB_TOKEN permissions"


def test_workflow_actions_are_sha_pinned():
    lines = TESTS_YML.read_text(encoding="utf-8").splitlines()
    refs = []
    for raw in lines:
        cleaned = _strip_comment(raw)
        m = re.match(r"^\s*(?:-\s+)?uses:\s*(\S+)", cleaned)
        if m:
            refs.append(m.group(1))

    assert len(refs) >= 4, (
        f"expected at least 4 action uses: entries across test and floors jobs, got {refs}"
    )
    for ref in refs:
        assert _SHA_ACTION_RE.match(ref), (
            f"workflow action {ref!r} must be pinned to a full 40-char commit SHA"
        )


def test_workflow_checkout_disables_persist_credentials():
    lines = TESTS_YML.read_text(encoding="utf-8").splitlines()
    checkout_blocks: list[list[str]] = []
    current: list[str] | None = None
    step_indent = 0

    for raw in lines:
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if re.match(r"^\s*-\s+uses:\s*actions/checkout@", cleaned):
            current = [cleaned.strip()]
            step_indent = indent
            checkout_blocks.append(current)
        elif current is not None:
            if indent <= step_indent:
                current = None
            else:
                current.append(cleaned.strip())

    assert len(checkout_blocks) >= 2, (
        "expected actions/checkout steps in both test and floors jobs"
    )
    for block in checkout_blocks:
        assert any(
            re.match(r"^persist-credentials:\s*false$", item) for item in block
        ), f"actions/checkout step must set persist-credentials: false: {block}"


def test_workflow_pip_installs_use_hash_pinned_lockfiles():
    lines = TESTS_YML.read_text(encoding="utf-8").splitlines()
    pip_lines = [
        _strip_comment(raw).strip()
        for raw in lines
        if "pip install" in _strip_comment(raw)
    ]

    assert len(pip_lines) == 2, (
        f"expected exactly 2 hash-pinned pip install commands (test + floors), got {pip_lines}"
    )
    referenced_lockfiles: set[str] = set()
    for cmd in pip_lines:
        assert "--upgrade" not in cmd and " -U" not in cmd, (
            f"CI must not run unpinned pip upgrade: {cmd!r}"
        )
        assert "--require-hashes" in cmd, (
            f"CI pip install must enforce --require-hashes: {cmd!r}"
        )
        m = re.search(r"-r\s+(\S+)", cmd)
        assert m, f"CI pip install must read from a lockfile (-r <path>): {cmd!r}"
        lock_rel = m.group(1)
        assert lock_rel != "requirements.txt", (
            "CI must install from a hash-pinned lockfile, not unpinned requirements.txt"
        )
        assert (ROOT / lock_rel).exists(), (
            f"CI references lockfile {lock_rel!r} which does not exist"
        )
        referenced_lockfiles.add(lock_rel)

    assert referenced_lockfiles == {
        ".github/requirements-ci.txt",
        ".github/requirements-floors.txt",
    }


def test_ci_lockfiles_pin_versions_and_sha256_hashes():
    for lockfile in (CI_LOCKFILE, FLOORS_LOCKFILE):
        entries = _parse_lockfile(lockfile)
        pkgs = {name for name, _, _ in entries}
        for required in ("rich", "textual", "pytest", "pan-scm-sdk"):
            assert required in pkgs, (
                f"{lockfile.name} must include pinned+hashed {required!r}"
            )


def test_lockfiles_stay_in_sync_with_requirements_txt_floors():
    floors: dict[str, str] = {}
    for raw in REQUIREMENTS_TXT.read_text(encoding="utf-8").splitlines():
        cleaned = _strip_comment(raw).strip()
        if not cleaned:
            continue
        m = _FLOOR_RE.match(cleaned)
        assert m, f"unexpected requirement line in requirements.txt: {cleaned!r}"
        floors[_norm_pkg(m.group(1))] = m.group(2)

    assert floors, "expected declared floors in requirements.txt"

    floors_lock = {name: ver for name, ver, _ in _parse_lockfile(FLOORS_LOCKFILE)}
    ci_lock = {name: ver for name, ver, _ in _parse_lockfile(CI_LOCKFILE)}

    for pkg, min_ver in floors.items():
        assert floors_lock.get(pkg) == min_ver, (
            f"{FLOORS_LOCKFILE.name} pins {pkg}=={floors_lock.get(pkg)} but "
            f"requirements.txt declares floor {pkg}>={min_ver}"
        )
        assert pkg in ci_lock, f"{CI_LOCKFILE.name} is missing runtime dep {pkg!r}"
        assert _version_tuple(ci_lock[pkg]) >= _version_tuple(min_ver), (
            f"{CI_LOCKFILE.name} pins {pkg}=={ci_lock[pkg]} below "
            f"requirements.txt floor {min_ver}"
        )
