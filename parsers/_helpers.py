from __future__ import annotations
from xml.etree.ElementTree import Element


def find_first(root: Element | None, *paths: str) -> Element | None:
    """Return the first container that exists at any of `paths` under `root`.

    Selection is by presence (`is not None`), never by Element truth value:
    a present-but-empty primary container is SELECTED rather than falling
    through to a legacy fallback path (#91). Returns None when `root` is
    None or no path matches.
    """
    if root is None:
        return None
    for path in paths:
        el = root.find(path)
        if el is not None:
            return el
    return None


def iter_entries(vsys_root: Element | None, shared_root: Element | None,
                 path: str):
    """Yield (entry, scope) for all entries at `path` under vsys and shared."""
    if vsys_root is not None:
        container = vsys_root.find(path)
        if container is not None:
            for entry in container.findall("entry"):
                yield entry, "vsys"
    if shared_root is not None:
        container = shared_root.find(path)
        if container is not None:
            for entry in container.findall("entry"):
                yield entry, "shared"


def scope_label(scope: str) -> str:
    # Escape the opening bracket so Rich renders literal "[shared]" instead
    # of consuming it as an (unknown) style tag, which blanked the Scope
    # cell for shared rows in every section (#115). vsys stays "" — the
    # implicit default scope is intentionally unlabelled.
    return "[dim]\\[shared][/dim]" if scope == "shared" else ""


def get_members(el: Element, path: str) -> list[str]:
    return [m.text or "" for m in el.findall(path)]


def get_zone_members(el: Element, side: str) -> list[str]:
    """Return zone members from a rule's ``<side><zone><member>`` block.

    PAN-OS nests zones under ``<from><zone><member>`` (and ``<to>``) for PBF
    and DoS rules; earlier synthetic fixtures used the flat
    ``<side><member>`` shape. Prefer the nested PAN-OS path and fall back to
    the flat path so exporter and viewers read both shapes identically (#159).
    """
    return get_members(el, f"{side}/zone/member") or get_members(el, f"{side}/member")


def fmt_any(value: str) -> str:
    """Render 'any' in a distinct style."""
    if value.strip() == "any":
        return "[dim italic]any[/dim italic]"
    return value


def fmt_members(members: list[str]) -> str:
    """Join member list; return 'any' if the only member is 'any'."""
    if not members:
        return "any"
    return "\n".join(members)


def grep_row(grep: str | None, *values: str) -> bool:
    """Return True if grep is None or any value contains grep (case-insensitive)."""
    if grep is None:
        return True
    needle = grep.lower()
    return any(needle in v.lower() for v in values)


BARE_PARENT_INTERFACE_TYPES = ("loopback", "tunnel", "vlan")


def next_free_bare_parent_name(bare_name: str, unit_names: set[str]) -> str:
    """Return the lowest-numbered '<bare>.N' not already used by a unit.

    SCM has no bare 'loopback'/'tunnel'/'vlan' variable, so a bare parent
    interface that carries its own IPs/management profile must be exported
    under a numbered name. Starting at .1 preserves the historical default,
    and skipping occupied numbers makes a collision with an existing
    '<bare>.1' unit deterministic instead of dropping the parent.
    """
    suffix = 1
    while f"{bare_name}.{suffix}" in unit_names:
        suffix += 1
    return f"{bare_name}.{suffix}"


def _has_bare_parent_config(container: Element) -> bool:
    return bool(
        [e for e in container.findall("ip/entry") if e.get("name")]
        or container.findtext("interface-management-profile")
    )


def bare_parent_interface_aliases(network_root: Element | None) -> dict[str, str]:
    """Map bare parent names exported under a distinct name to that name.

    Every bare-parent export consumer (interface exporters, export
    reconciliation, and VR export) uses this helper so they all agree on the
    deterministic '<bare>.N' choice when '<bare>.1' is already occupied by a
    unit. Viewer and TUI getters intentionally keep raw PAN-OS bare names.
    """
    if network_root is None:
        return {}
    iface_root = network_root.find("interface")
    if iface_root is None:
        return {}
    aliases: dict[str, str] = {}
    for bare_name in BARE_PARENT_INTERFACE_TYPES:
        container = iface_root.find(bare_name)
        if container is None or not _has_bare_parent_config(container):
            continue
        unit_names = {
            e.get("name", "") for e in container.findall("units/entry")
        }
        aliases[bare_name] = next_free_bare_parent_name(bare_name, unit_names)
    return aliases
