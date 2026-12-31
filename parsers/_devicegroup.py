"""Panorama device-group scope resolution.

A device group's objects live in ``devices/entry/device-group/entry[@name=X]``
using the same relative paths a firewall vsys uses (``address``, ``service``,
``tag``, ``profiles/...``), so a device-group entry can stand in for
``vsys_root`` in every object parser. Policy lives under ``pre-rulebase`` and
``post-rulebase`` (mirroring ``shared/pre-rulebase`` and ``shared/post-rulebase``).

Panorama inheritance is flattened here into one synthetic root:
- **Objects**: highest precedence first — the named group, its parent, the
  parent's parent ..., then ``<shared>``. A name defined at a more-specific
  level shadows the same name at every ancestor/shared level (appears once).
- **Pre-rulebase**: evaluated top-down — ``<shared>``, highest ancestor, ...,
  parent, then the named group.
- **Post-rulebase**: evaluated bottom-up — the named group, parent, ...,
  highest ancestor, then ``<shared>``.
- **Duplicate rule names** within the same ``(rulebase, rule_type)`` across
  scopes keep the more-specific scope's definition and record a warning.
"""
from __future__ import annotations

from typing import NamedTuple
from xml.etree.ElementTree import Element, SubElement

# Rulebase sub-containers exported by panparser.
_EXPORTED_RULE_TYPES = (
    "security", "nat", "decryption", "authentication",
    "pbf", "application-override", "qos", "dos",
)
_EXPORTED_RULE_TYPE_SET = frozenset(_EXPORTED_RULE_TYPES)

# Containers the exporter reads (parser-relative top-level names). Anything
# else present in a device group is reported as not exported.
_EXPORTED_TAGS = frozenset({
    "address", "address-group", "tag", "service", "service-group",
    "application-group", "application", "application-filter", "schedule",
    "external-list", "profile-group", "profiles", "log-settings",
    "authentication-profile", "server-profile",
    "pre-rulebase", "post-rulebase",
})

# Children of a device-group entry that are not object containers (skipped by
# _merge; pre/post-rulebase are merged separately with rulebase semantics).
_NON_OBJECT_TAGS = frozenset({
    "devices", "parent-dg", "description", "id", "reference-templates",
    "pre-rulebase", "post-rulebase",
})


class DeviceGroupNotFoundError(Exception):
    """Requested device group does not exist (mirrors VsysNotFoundError)."""

    def __init__(self, name: str, available: list[str]):
        self.device_group = name
        self.available = available
        listing = ", ".join(available) if available else "(none: no device groups in this config)"
        super().__init__(f"device group '{name}' not found; available: {listing}")


class DeviceGroupScope(NamedTuple):
    root: Element          # synthetic root (merged objects + pre/post-rulebase)
    name: str
    chain: list[str]       # [name, parent, grandparent, ...] actually merged
    warnings: list[str]    # hierarchy / duplicate-rule warnings
    unexported: tuple | list = ()   # "Group/container" present but not exported
    include_ancestors: bool = True
    include_shared: bool = True


def _clone_element(elem: Element) -> Element:
    """Iteratively deep-copy an Element subtree without Python recursion."""
    root_copy = Element(elem.tag, dict(elem.attrib))
    root_copy.text = elem.text
    root_copy.tail = elem.tail
    stack: list[tuple[Element, Element]] = [(elem, root_copy)]
    while stack:
        src_node, dst_node = stack.pop()
        for child in src_node:
            child_copy = Element(child.tag, dict(child.attrib))
            child_copy.text = child.text
            child_copy.tail = child.tail
            dst_node.append(child_copy)
            if len(child):
                stack.append((child, child_copy))
    return root_copy


def _merge(dst: Element, src: Element, top: bool) -> None:
    """Merge src's object containers into dst; entries already in dst win."""
    stack: list[tuple[Element, Element, bool]] = [(dst, src, top)]
    while stack:
        cur_dst, cur_src, is_top = stack.pop()
        have = {e.get("name") for e in cur_dst if e.tag == "entry"}
        next_pairs: list[tuple[Element, Element, bool]] = []
        for child in cur_src:
            if is_top and child.tag in _NON_OBJECT_TAGS:
                continue
            if child.tag == "entry":
                if child.get("name") not in have:
                    cur_dst.append(_clone_element(child))
                    have.add(child.get("name"))
            elif len(child):
                sub = cur_dst.find(child.tag)
                if sub is None:
                    sub = SubElement(cur_dst, child.tag)
                next_pairs.append((sub, child, False))
            elif cur_dst.find(child.tag) is None:
                cur_dst.append(_clone_element(child))
        stack.extend(reversed(next_pairs))


def _merge_rulebases(
    dst: Element,
    scopes_specific_first: list[tuple[str, Element]],
    warnings: list[str],
) -> None:
    """Merge pre-rulebase (top-down) and post-rulebase (bottom-up) into dst.

    ``scopes_specific_first`` lists ``(scope_name, element)`` from most
    specific (named device group) to least specific (highest ancestor, then
    ``shared`` if included). If two scopes define the same rule name in the
    same ``(rulebase, rule_type)``, the more-specific scope wins and a warning
    is appended.
    """
    for rb_tag, eval_order in (
        ("pre-rulebase", list(reversed(scopes_specific_first))),
        ("post-rulebase", list(scopes_specific_first)),
    ):
        rb_el: Element | None = None
        for rule_type in _EXPORTED_RULE_TYPES:
            winner: dict[str, str] = {}
            seen_in: dict[str, list[str]] = {}
            for scope_name, scope_el in scopes_specific_first:
                rules_el = scope_el.find(f"{rb_tag}/{rule_type}/rules")
                if rules_el is None:
                    continue
                for entry in rules_el.findall("entry"):
                    rname = entry.get("name", "")
                    scopes = seen_in.setdefault(rname, [])
                    if scope_name not in scopes:
                        scopes.append(scope_name)
                    if rname not in winner:
                        winner[rname] = scope_name

            for rname, scopes in seen_in.items():
                if len(scopes) > 1:
                    warnings.append(
                        f"Duplicate {rule_type} rule '{rname}' in {rb_tag} "
                        f"across scopes ({', '.join(scopes)}); kept definition "
                        f"from '{winner[rname]}'."
                    )

            entries: list[Element] = []
            for scope_name, scope_el in eval_order:
                rules_el = scope_el.find(f"{rb_tag}/{rule_type}/rules")
                if rules_el is None:
                    continue
                for entry in rules_el.findall("entry"):
                    if winner.get(entry.get("name", "")) == scope_name:
                        entries.append(_clone_element(entry))

            if entries:
                if rb_el is None:
                    rb_el = SubElement(dst, rb_tag)
                type_el = SubElement(rb_el, rule_type)
                rules_dst = SubElement(type_el, "rules")
                for entry in entries:
                    rules_dst.append(entry)


def unexported_rulebase_containers(scope_name: str, scope_el: Element) -> list[str]:
    """Return 'scope/pre|post-rulebase/<tag>' for rulebase children not exported."""
    found: list[str] = []
    for rb_tag in ("pre-rulebase", "post-rulebase"):
        rb_el = scope_el.find(rb_tag)
        if rb_el is None:
            continue
        for rb_child in rb_el:
            if rb_child.tag not in _EXPORTED_RULE_TYPE_SET:
                found.append(f"{scope_name}/{rb_tag}/{rb_child.tag}")
    return found


def _unwrap_if_response(root: Element) -> Element:
    if root.tag == "response":
        result = root.find("result")
        if result is not None:
            config = result.find("config")
            if config is not None:
                return config
    return root


def list_device_groups(config_root: Element) -> list[str]:
    dgs = _dg_container(_unwrap_if_response(config_root))
    return [e.get("name", "") for e in dgs] if dgs is not None else []


def _dg_container(config_root: Element) -> Element | None:
    device_entry = config_root.find("devices/entry")
    if device_entry is None:
        device_entry = config_root
    return device_entry.find("device-group")


def _parent_of(config_root: Element, dg: Element,
               warnings: list[str]) -> str | None:
    """Parent group name. <readonly> (Panorama's maintained hierarchy) wins
    over an inline <parent-dg>; a disagreement adds a warning."""
    inline = (dg.findtext("parent-dg") or "").strip() or None
    readonly_found = False
    readonly: str | None = None
    for entry in config_root.findall(
        "readonly/devices/entry/device-group/entry"
    ):
        if entry.get("name") == dg.get("name"):
            readonly_found = True
            readonly = (entry.findtext("parent-dg") or "").strip() or None
            break
    if readonly_found:
        if inline and inline != readonly:
            if readonly is not None:
                warnings.append(
                    f"Device group '{dg.get('name')}' has conflicting parents: "
                    f"inline parent-dg '{inline}' vs readonly '{readonly}'; "
                    f"using the readonly value '{readonly}'."
                )
            else:
                warnings.append(
                    f"Device group '{dg.get('name')}' has conflicting parents: "
                    f"inline parent-dg '{inline}' vs readonly (no parent / root); "
                    "using the readonly hierarchy (no parent)."
                )
        return readonly
    return inline


def resolve_device_group(config_root: Element, name: str,
                         shared_root: Element | None,
                         include_ancestors: bool = True) -> DeviceGroupScope:
    """Build the merged object + rulebase root for device group ``name``.

    ``config_root`` must already be unwrapped from any API ``<response>``.
    Raises DeviceGroupNotFoundError for an unknown group. An unknown or
    cyclic ``parent-dg`` is not fatal: the chain stops there and a warning
    is returned. With ``include_ancestors=False`` only the named group (plus
    shared) is merged. The source tree is never modified or aliased.
    """
    container = _dg_container(config_root)
    groups = {e.get("name"): e for e in container} if container is not None else {}
    if name not in groups:
        raise DeviceGroupNotFoundError(name, list_device_groups(config_root))

    chain: list[str] = []
    warnings: list[str] = []
    unexported: list[str] = []
    scopes_specific_first: list[tuple[str, Element]] = []
    merged = Element("entry", {"name": name})
    current: str | None = name
    while current is not None:
        if current in chain:
            warnings.append(
                f"Device group hierarchy cycle at '{current}'; ancestors "
                "above it were not included."
            )
            break
        dg = groups.get(current)
        if dg is None:
            warnings.append(
                f"Parent device group '{current}' (of '{chain[-1]}') was not "
                "found in the config; its objects (and its ancestors') were "
                "not included."
            )
            break
        chain.append(current)
        scopes_specific_first.append((current, dg))
        _merge(merged, dg, True)
        for child in dg:
            if child.tag in ("pre-rulebase", "post-rulebase"):
                for rb_child in child:
                    if rb_child.tag not in _EXPORTED_RULE_TYPE_SET:
                        unexported.append(f"{current}/{child.tag}/{rb_child.tag}")
            elif child.tag not in _EXPORTED_TAGS and child.tag not in (
                "devices", "parent-dg", "description", "id",
                "reference-templates",
            ):
                unexported.append(f"{current}/{child.tag}")
        parent = _parent_of(config_root, dg, warnings)
        current = parent if include_ancestors else None
    if shared_root is not None:
        _merge(merged, shared_root, True)
        scopes_specific_first.append(("shared", shared_root))
        unexported.extend(unexported_rulebase_containers("shared", shared_root))
    _merge_rulebases(merged, scopes_specific_first, warnings)
    return DeviceGroupScope(
        merged, name, chain, warnings, unexported,
        include_ancestors, shared_root is not None,
    )
