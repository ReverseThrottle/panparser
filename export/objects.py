"""Dict-returning exporters for all PAN-OS object types.

Each function returns a list of dicts shaped to match scm-mcp create function params.
The 'folder' key is intentionally omitted — the migration script supplies it at push time.
"""
from __future__ import annotations
from contextlib import contextmanager
from contextvars import ContextVar
from xml.etree.ElementTree import Element

from parsers._helpers import (
    bare_parent_interface_aliases,
    iter_entries,
    get_members,
    find_first,
)

_PARSE_WARNINGS: ContextVar[list[dict] | None] = ContextVar(
    "_PARSE_WARNINGS", default=None
)


@contextmanager
def collect_parse_warnings(warnings: list[dict]):
    """Collect malformed-value warnings emitted by _parse_int during build_export()."""
    token = _PARSE_WARNINGS.set(warnings)
    try:
        yield
    finally:
        _PARSE_WARNINGS.reset(token)


def _parse_int(
    text: str | None,
    *,
    object_path: str | None = None,
    field: str | None = None,
    default: int | None = None,
) -> int | None:
    """Parse an integer XML leaf, skipping or defaulting malformed text.

    When called inside ``collect_parse_warnings`` (used by ``build_export``),
    non-empty malformed text appends a ``warn`` migration warning identifying
    the object and field so invalid values are reported instead of aborting
    the export.
    """
    if text is None:
        return default
    stripped = text.strip()
    if not stripped:
        return default
    try:
        return int(stripped)
    except ValueError:
        warnings = _PARSE_WARNINGS.get()
        if warnings is not None and object_path and field:
            action = (
                f"using default {default}" if default is not None
                else "field skipped"
            )
            warnings.append({
                "severity": "warn",
                "object_path": object_path,
                "message": (
                    f"Malformed integer value {stripped!r} for '{field}' ({action})."
                ),
            })
        return default

# ── PAN-OS color token → SCM color name ──────────────────────────────────────
# SCM valid colors: Azure Blue, Black, Blue, Blue Gray, Blue Violet, Brown,
# Burnt Sienna, Cerulean Blue, Chestnut, Cobalt Blue, Copper, Cyan, Forest Green,
# Gold, Gray, Green, Lavender, Light Gray, Light Green, Lime, Magenta, Mahogany,
# Maroon, Medium Blue, Medium Rose, Medium Violet, Midnight Blue, Olive, Orange,
# Orchid, Peach, Purple, Red, Red Violet, Red-Orange, Salmon, Thistle,
# Turquoise Blue, Violet Blue, Yellow, Yellow-Orange
_PANOS_COLORS = {
    "color1":  "Red",
    "color2":  "Orange",
    "color3":  "Yellow",
    "color4":  "Green",
    "color5":  "Blue",
    "color6":  "Purple",
    "color7":  "Brown",
    "color8":  "Cyan",        # PAN-OS "Teal" → closest SCM match
    "color9":  "Olive",
    "color10": "Maroon",
    "color11": "Cyan",
    "color12": "Gold",
    "color13": "Forest Green",
    "color14": "Cobalt Blue",  # PAN-OS "Blue (Phishing)" → closest SCM match
    "color15": "Midnight Blue",
    "color16": "Orchid",
    "color17": "Gray",
}

# ── PAN-OS addr-type → SCM field name ────────────────────────────────────────
_ADDR_TYPE_MAP = {
    "ip-netmask": "ip_netmask",
    "ip-range":   "ip_range",
    "ip-wildcard": "ip_wildcard",
    "fqdn":       "fqdn",
}


def export_tags(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "tag"):
        name = entry.get("name", "")
        color_raw = entry.findtext("color") or ""
        comments = entry.findtext("comments") or ""
        d: dict = {"name": name}
        scm_color = _PANOS_COLORS.get(color_raw)
        if scm_color:
            d["color"] = scm_color
        if comments:
            d["comments"] = comments
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_addresses(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "address"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        tags = get_members(entry, "tag/member")
        d: dict = {"name": name}
        for panos_key, scm_key in _ADDR_TYPE_MAP.items():
            val = entry.findtext(panos_key)
            if val is not None:
                d[scm_key] = val
                break
        if desc:
            d["description"] = desc
        if tags:
            d["tag"] = tags
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_address_groups(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "address-group"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        tags = get_members(entry, "tag/member")
        static = get_members(entry, "static/member")
        dyn_filter = entry.findtext("dynamic/filter") or ""
        d: dict = {"name": name}
        if static:
            d["static"] = static
        elif dyn_filter:
            d["dynamic_filter"] = dyn_filter
        if desc:
            d["description"] = desc
        if tags:
            d["tag"] = tags
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_services(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "service"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        tags = get_members(entry, "tag/member")
        d: dict = {"name": name}
        for proto in ("tcp", "udp", "sctp"):
            proto_el = entry.find(f"protocol/{proto}")
            if proto_el is not None:
                dst = proto_el.findtext("port") or ""
                src = proto_el.findtext("source-port") or ""
                d["protocol"] = proto
                d["destination_port"] = dst
                if src:
                    d["source_port"] = src
                break
        if desc:
            d["description"] = desc
        if tags:
            d["tag"] = tags
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_service_groups(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "service-group"):
        name = entry.get("name", "")
        members = get_members(entry, "members/member")
        tags = get_members(entry, "tag/member")
        d: dict = {"name": name, "members": members}
        if tags:
            d["tag"] = tags
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_application_groups(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "application-group"):
        name = entry.get("name", "")
        members = get_members(entry, "members/member")
        out.append({"name": name, "members": members})
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_profile_groups(vsys_root, shared_root) -> list[dict]:
    """Export security profile groups.

    PAN-OS field → SCM field:
      virus        → virus_and_wildfire_analysis
      spyware      → spyware
      vulnerability → vulnerability
      url-filtering → url_filtering
      wildfire-analysis → virus_and_wildfire_analysis (merged with virus in SCM)
      file-blocking → file_blocking
      dns-security  → dns_security
      data-filtering → data_filtering (kept for documentation only — #111)

    Keep-vs-drop decision (#111): the ``data_filtering`` reference is KEPT
    in the exported group even though Data Filtering profiles themselves
    are never exported — the pinned pan-scm-sdk (0.14.0) has no Data
    Filtering profile model, so there is no SCM target to push them into.
    Keeping the reference preserves the source config's intent in the
    migration artifact; ``build_export`` emits one migration warning per
    referencing group (via ``find_profile_groups_with_data_filtering``)
    so the dangling reference is never silent.
    """
    _FIELD_MAP = {
        "virus":              "virus_and_wildfire_analysis",
        "spyware":            "spyware",
        "vulnerability":      "vulnerability",
        "url-filtering":      "url_filtering",
        "wildfire-analysis":  "virus_and_wildfire_analysis",
        "file-blocking":      "file_blocking",
        "dns-security":       "dns_security",
        "data-filtering":     "data_filtering",
    }
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profile-group"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        for panos_field, scm_field in _FIELD_MAP.items():
            val = entry.findtext(f"{panos_field}/member")
            if val and scm_field not in d:   # first match wins for merged fields
                d[scm_field] = [val]
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def find_profile_groups_dropping_wildfire(vsys_root, shared_root) -> list[dict]:
    """Profile groups that name different Antivirus and WildFire Analysis profiles.

    SCM has one ``virus_and_wildfire_analysis`` slot per group, and
    ``export_profile_groups`` keeps the Antivirus reference, so the WildFire
    reference is dropped. Returned so the caller can warn about it.
    """
    found = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profile-group"):
        virus = entry.findtext("virus/member")
        wildfire = entry.findtext("wildfire-analysis/member")
        if virus and wildfire and virus != wildfire:
            found.append({
                "name": entry.get("name", ""),
                "virus": virus,
                "wildfire": wildfire,
            })
    found.sort(key=lambda x: x["name"].lower())
    return found


def find_profile_groups_with_data_filtering(vsys_root, shared_root) -> list[dict]:
    """Profile groups that reference a Data Filtering profile (#111).

    Data Filtering profiles have no SCM equivalent at the pinned
    pan-scm-sdk (0.14.0), so no exporter exists for them.
    ``export_profile_groups`` keeps the group's ``data_filtering``
    reference for documentation only, but the referenced profile itself
    is never exported. Returned so the caller can warn about it.
    """
    found = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profile-group"):
        val = entry.findtext("data-filtering/member")
        if val:
            found.append({
                "name": entry.get("name", ""),
                "data_filtering": val,
            })
    found.sort(key=lambda x: x["name"].lower())
    return found


def export_url_categories(vsys_root, shared_root) -> list[dict]:
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/custom-url-category"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        cat_type = entry.findtext("type") or "URL List"
        urls = get_members(entry, "list/member")
        d: dict = {"name": name, "type": cat_type, "list": urls}
        if desc:
            d["description"] = desc
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_zones(vsys_root) -> list[dict]:
    """Zones live under vsys, not network, in PAN-OS."""
    out = []
    if vsys_root is None:
        return out
    container = vsys_root.find("zone")
    if container is None:
        return out
    for zone in container.findall("entry"):
        name = zone.get("name", "")
        # Determine zone type
        for ztype in ("layer3", "layer2", "virtual-wire", "tap", "tunnel", "external"):
            el = zone.find(f"network/{ztype}")
            if el is not None:
                ifaces = get_members(el, "member")
                break
        else:
            ztype = "layer3"
            ifaces = []
        enable_uid = zone.findtext("enable-user-identification") == "yes"
        zpp = zone.findtext("zone-protection-profile") or ""
        log_setting = zone.findtext("log-setting") or ""
        d: dict = {
            "name": name,
            "zone_type": ztype.replace("-", "_"),
        }
        if ifaces:
            d["interfaces"] = ifaces
        if enable_uid:
            d["enable_user_identification"] = True
        if zpp:
            d["zone_protection_profile"] = zpp
        if log_setting:
            d["log_setting"] = log_setting
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def _extract_profile_setting(rule: Element) -> dict | None:
    pg = rule.findtext("profile-setting/group/member")
    if pg:
        return {"group": [pg]}
    profiles_el = rule.find("profile-setting/profiles")
    if profiles_el is not None:
        ps: dict = {}
        for ptype in ("virus", "spyware", "vulnerability", "url-filtering",
                      "file-blocking", "wildfire-analysis", "data-filtering"):
            val = profiles_el.findtext(f"{ptype}/member")
            if val:
                # SCM uses underscores
                ps[ptype.replace("-", "_")] = [val]
        if ps:
            return ps
    return None


_HANDLED_SECURITY_RULE_TAGS = frozenset({
    "action",
    "application",
    "category",
    "description",
    "destination",
    "destination-hip",
    "disabled",
    "from",
    "hip-profiles",
    "log-end",
    "log-setting",
    "log-start",
    "negate-destination",
    "negate-source",
    "profile-setting",
    "schedule",
    "service",
    "source",
    "source-hip",
    "source-user",
    "tag",
    "to",
})


def _is_active_rule_child(el: Element) -> bool:
    """True if an unhandled security-rule child carries non-default config."""
    if el.tag == "rule-type":
        val = (el.text or "").strip().lower()
        return bool(val) and val != "universal"
    if el.tag == "follow-c2s-flow":
        return True
    children = list(el)
    if not children:
        if el.attrib:
            return True
        val = (el.text or "").strip().lower()
        return bool(val) and val not in ("no", "any")
    return any(_is_active_rule_child(c) for c in children)


def _find_rules_container(
    root: Element | None,
    rule_type: str,
    rulebase: str | None = None,
    *,
    legacy_fallback: bool = False,
) -> Element | None:
    """Locate a policy rules container under a vsys, device group, or shared root.

    - ``rulebase=None`` (firewall vsys): ``rulebase/<rule_type>/rules``
      (with optional ``<rule_type>/rules`` legacy fallback).
    - ``rulebase="pre"`` (Panorama): ``pre-rulebase/<rule_type>/rules``.
    - ``rulebase="post"`` (Panorama): ``post-rulebase/<rule_type>/rules``.
    """
    if root is None:
        return None
    if rulebase == "pre":
        return root.find(f"pre-rulebase/{rule_type}/rules")
    if rulebase == "post":
        return root.find(f"post-rulebase/{rule_type}/rules")
    if rulebase is not None:
        raise ValueError(f"Unsupported rulebase: {rulebase!r} (expected 'pre', 'post', or None)")
    if legacy_fallback:
        return find_first(root, f"rulebase/{rule_type}/rules", f"{rule_type}/rules")
    return root.find(f"rulebase/{rule_type}/rules")


def export_security_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    out = []
    container = _find_rules_container(
        vsys_root, "security", rulebase, legacy_fallback=True
    )
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        disabled = rule.findtext("disabled") == "yes"
        action = rule.findtext("action") or "allow"
        src_zones = get_members(rule, "from/member")
        dst_zones = get_members(rule, "to/member")
        src_addrs = get_members(rule, "source/member")
        dst_addrs = get_members(rule, "destination/member")
        apps = get_members(rule, "application/member")
        services = get_members(rule, "service/member")
        tags = get_members(rule, "tag/member")
        desc = rule.findtext("description") or ""
        log_setting = rule.findtext("log-setting") or ""
        log_start = rule.findtext("log-start")
        log_end = rule.findtext("log-end")
        negate_src = rule.findtext("negate-source") == "yes"
        negate_dst = rule.findtext("negate-destination") == "yes"
        profile_setting = _extract_profile_setting(rule)
        schedule = (rule.findtext("schedule") or "").strip()

        categories = get_members(rule, "category/member")
        source_users = get_members(rule, "source-user/member")
        src_hip = get_members(rule, "source-hip/member")
        legacy_hip = get_members(rule, "hip-profiles/member")
        shadowed_legacy_hip = False
        if not src_hip and legacy_hip:
            src_hip = legacy_hip
        elif src_hip and legacy_hip:
            src_hip_set = set(src_hip)
            shadowed_legacy_hip = any(
                m.lower() != "any" and m not in src_hip_set for m in legacy_hip
            )
        dst_hip = get_members(rule, "destination-hip/member")

        d: dict = {
            "name": name,
            "action": action,
            "source_zone": src_zones or ["any"],
            "destination_zone": dst_zones or ["any"],
            "source": src_addrs or ["any"],
            "destination": dst_addrs or ["any"],
            "application": apps or ["any"],
            "service": services or ["application-default"],
            "category": categories or ["any"],
            "source_user": source_users or ["any"],
        }
        if disabled:
            d["disabled"] = True
        if tags:
            d["tag"] = tags
        if desc:
            d["description"] = desc
        if log_setting:
            d["log_setting"] = log_setting
        if log_start is not None:
            d["log_start"] = log_start == "yes"
        if log_end is not None:
            d["log_end"] = log_end == "yes"
        if negate_src:
            d["negate_source"] = True
        if negate_dst:
            d["negate_destination"] = True
        if profile_setting:
            d["profile_setting"] = profile_setting
        if schedule:
            d["schedule"] = schedule
        if src_hip:
            d["source_hip"] = src_hip
        if dst_hip:
            d["destination_hip"] = dst_hip

        non_any_src_hip = [m for m in src_hip if m.lower() != "any"]
        non_any_dst_hip = [m for m in dst_hip if m.lower() != "any"]
        if non_any_src_hip or non_any_dst_hip:
            hip_parts = []
            if non_any_src_hip:
                hip_parts.append(f"source-hip ({', '.join(non_any_src_hip)})")
            if non_any_dst_hip:
                hip_parts.append(f"destination-hip ({', '.join(non_any_dst_hip)})")
            d.setdefault("_migration_notes", []).append(
                f"references HIP profile(s) via {'; '.join(hip_parts)} — "
                "panparser does not export HIP objects/profiles; create them in SCM "
                "before pushing this rule"
            )

        unsupported: list[str] = []
        if shadowed_legacy_hip:
            unsupported.append("hip-profiles")
        for child in rule:
            if child.tag in _HANDLED_SECURITY_RULE_TAGS:
                continue
            if child.tag not in unsupported and _is_active_rule_child(child):
                unsupported.append(child.tag)
        _note_unsupported(d, unsupported)

        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


def _extract_source_translation(
    rule: Element, unsupported: list[str] | None = None
) -> dict | None:
    src_nat = rule.find("source-translation")
    if src_nat is None:
        return None
    # dynamic-ip-and-port
    dipap = src_nat.find("dynamic-ip-and-port")
    if dipap is not None:
        iface_el = dipap.find("interface-address")
        if iface_el is not None:
            iface = iface_el.findtext("interface") or ""
            ip = iface_el.findtext("ip") or ""
            ia: dict = {"interface": iface}
            if ip:
                ia["ip"] = ip
            return {"dynamic_ip_and_port": {"interface_address": ia}}
        translated = get_members(dipap, "translated-address/member")
        if translated:
            return {"dynamic_ip_and_port": {"translated_address": translated}}
    # dynamic-ip
    dip = src_nat.find("dynamic-ip")
    if dip is not None:
        translated = get_members(dip, "translated-address/member")
        dip_out: dict = {"translated_address": translated}
        fb = dip.find("fallback")
        if fb is not None:
            fb_addrs = get_members(fb, "translated-address/member")
            if fb_addrs:
                dip_out["fallback_type"] = "translated_address"
                dip_out["fallback_address"] = fb_addrs
            extra_tags = [c.tag for c in fb if c.tag != "translated-address"]
            if unsupported is not None:
                if extra_tags:
                    for tag in extra_tags:
                        unsupported.append(
                            f"source-translation/dynamic-ip/fallback/{tag}"
                        )
                elif not fb_addrs:
                    ta = fb.find("translated-address")
                    if (
                        (ta is not None and (len(ta) or (ta.text or "").strip()))
                        or (fb.text or "").strip()
                    ):
                        unsupported.append("source-translation/dynamic-ip/fallback")
        return {"dynamic_ip": dip_out}
    # static-ip
    sip = src_nat.find("static-ip")
    if sip is not None:
        translated = sip.findtext("translated-address") or ""
        d: dict = {"static_ip": {"translated_address": translated}}
        if sip.findtext("bi-directional") == "yes":
            d["static_ip"]["bi_directional"] = "yes"
        return d
    return None


def _extract_destination_translation(rule: Element) -> dict | None:
    # PAN-OS emits either <destination-translation> (static) or
    # <dynamic-destination-translation> (dynamic destination NAT, e.g.
    # UTURN_OWL_Allin1 in uaf-core-fw-20261221.xml); both containers carry
    # the same <translated-address>/<translated-port> children, so they map
    # to the same export shape. If a rule somehow carries both, the static
    # form wins; the dynamic form is only consulted when the static one is
    # absent or empty, so no translation is silently dropped either way.
    for tag in ("destination-translation", "dynamic-destination-translation"):
        dst_nat = rule.find(tag)
        if dst_nat is None:
            continue
        d: dict = {}
        addr = dst_nat.findtext("translated-address")
        port = _parse_int(
            dst_nat.findtext("translated-port"),
            object_path=f"policy/nat_rules/{rule.get('name', '')}",
            field=f"{tag}/translated-port",
        )
        if addr:
            d["translated_address"] = addr
        if port is not None:
            d["translated_port"] = port
        if d:
            return d
    return None


def _extract_gp_client_auth(container: Element) -> list[dict]:
    """Extract portal-config/client-auth/entry into flat dicts.

    Structure is a flat set of scalar fields per entry (confirmed against
    440-config.xml and uas-config.xml), so full fidelity is straightforward
    unlike client-config/satellite-config.
    """
    out = []
    for ca in container.findall("entry"):
        d: dict = {"name": ca.get("name", "")}
        for scm_key, xml_tag, is_bool in (
            ("user_credential_or_client_cert_required",
             "user-credential-or-client-cert-required", True),
            ("os", "os", False),
            ("authentication_profile", "authentication-profile", False),
            ("authentication_message", "authentication-message", False),
            ("auto_retrieve_passcode", "auto-retrieve-passcode", True),
            ("use_default_browser", "use-default-browser", True),
            ("username_label", "username-label", False),
            ("password_label", "password-label", False),
        ):
            val = ca.findtext(xml_tag)
            if val is not None:
                d[scm_key] = (val.lower() == "yes") if is_bool else val
        out.append(d)
    return out


def export_gp_portals(vsys_root) -> list[dict]:
    """Export GlobalProtect portals from vsys/global-protect/global-protect-portal.

    v1 scope mirrors the existing TUI renderer (render_gp_portals in
    parsers/globalprotect.py), which has already been vetted against real
    data in 440-config.xml and uas-config.xml: `name`, `local_address`
    (portal-config/local-address/ip/ipv4), `ssl_tls_service_profile`
    (portal-config/ssl-tls-service-profile), and the portal-config/client-auth
    entries (a flat structure, so full fields are extracted rather than just
    a count).

    Known limitations (intentionally NOT parsed in this pass):
      - `client-config` — GlobalProtect agent/app behavior config (gateway
        assignment lists, HIP collection, agent UI, root CA, gp-app-config
        key/value settings, etc.). This is a very deep, agent-behavior-shaped
        construct with no direct SCM object mapping today.
      - `satellite-config` — GlobalProtect satellite (site-to-site) settings,
        e.g. client-certificate. Also out of scope for this pass.
    Both sections are present in both real configs checked into this repo
    (440-config.xml, uas-config.xml) and are simply omitted from the export
    rather than silently dropped without comment — see issue #45 for tracking.
    """
    out = []
    if vsys_root is None:
        return out
    container = vsys_root.find("global-protect/global-protect-portal")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        local_addr = entry.findtext("portal-config/local-address/ip/ipv4")
        if local_addr:
            d["local_address"] = local_addr
        ssl_profile = entry.findtext("portal-config/ssl-tls-service-profile")
        if ssl_profile:
            d["ssl_tls_service_profile"] = ssl_profile
        client_auth_container = entry.find("portal-config/client-auth")
        client_auth = (
            _extract_gp_client_auth(client_auth_container)
            if client_auth_container is not None
            else []
        )
        d["client_auth"] = client_auth
        d["client_auth_count"] = len(client_auth)
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_ike_crypto_profiles(network_root: Element | None) -> list[dict]:
    if network_root is None:
        return []
    container = network_root.find("ike/crypto-profiles/ike-crypto-profiles")
    if container is None:
        return []
    out = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {
            "name": name,
            "hash": get_members(entry, "hash/member"),
            "encryption": get_members(entry, "encryption/member"),
            "dh_group": get_members(entry, "dh-group/member"),
        }
        lt = entry.find("lifetime")
        if lt is not None:
            child = next(iter(lt), None)
            if child is not None:
                lt_val = _parse_int(
                    child.text,
                    object_path=f"network/ike_crypto_profiles/{name}",
                    field=f"lifetime/{child.tag}",
                )
                if lt_val is not None:
                    d["lifetime"] = {child.tag: lt_val}
        out.append(d)
    return out


def export_gp_app_crypto_profiles(network_root: Element | None) -> list[dict]:
    """GlobalProtect app crypto profiles — sibling of ike-crypto-profiles under
    ike/crypto-profiles. Same entry shape (name/encryption/authentication
    member lists) but no hash/dh-group/lifetime fields."""
    if network_root is None:
        return []
    container = network_root.find("ike/crypto-profiles/global-protect-app-crypto-profiles")
    if container is None:
        return []
    out = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {
            "name": name,
            "encryption": get_members(entry, "encryption/member"),
            "authentication": get_members(entry, "authentication/member"),
        }
        out.append(d)
    return out


def export_ipsec_crypto_profiles(network_root: Element | None) -> list[dict]:
    if network_root is None:
        return []
    container = network_root.find("ike/crypto-profiles/ipsec-crypto-profiles")
    if container is None:
        return []
    out = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        esp = entry.find("esp")
        if esp is not None:
            d["esp"] = {
                "encryption": get_members(esp, "encryption/member"),
                "authentication": get_members(esp, "authentication/member"),
            }
        dh = entry.findtext("dh-group")
        if dh:
            d["dh_group"] = dh
        lt = entry.find("lifetime")
        if lt is not None:
            child = next(iter(lt), None)
            if child is not None:
                lt_val = _parse_int(
                    child.text,
                    object_path=f"network/ipsec_crypto_profiles/{name}",
                    field=f"lifetime/{child.tag}",
                )
                if lt_val is not None:
                    d["lifetime"] = {child.tag: lt_val}
        ls = entry.find("lifesize")
        if ls is not None:
            child = next(iter(ls), None)
            if child is not None:
                ls_val = _parse_int(
                    child.text,
                    object_path=f"network/ipsec_crypto_profiles/{name}",
                    field=f"lifesize/{child.tag}",
                )
                if ls_val is not None:
                    d["lifesize"] = {child.tag: ls_val}
        out.append(d)
    return out


def export_ike_gateways(network_root: Element | None) -> list[dict]:
    """PSK keys are encrypted in PAN-OS XML — replaced with a placeholder.

    Every gateway (PSK- or certificate-authenticated) is exported with the
    placeholder-PSK authentication shape; admin must reconfigure each IKE
    gateway's real authentication (PSK or certificate) in SCM after migration.
    Local-address bindings (_local_ip/_local_iface) and certificate-auth
    detection (_cert_auth) are captured as underscore-prefixed metadata keys
    so writer.py can emit per-gateway warnings; writer.py pops them before
    serializing the list to JSON.
    """
    if network_root is None:
        return []
    container = network_root.find("ike/gateway")
    if container is None:
        return []
    out = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {
            "name": name,
            "authentication": {"pre_shared_key": {"key": "MIGRATION-PLACEHOLDER-PSK"}},
        }

        # Peer address
        peer_ip = entry.findtext("peer-address/ip")
        peer_fqdn = entry.findtext("peer-address/fqdn")
        if peer_ip:
            d["peer_address"] = {"ip": peer_ip}
        elif peer_fqdn:
            d["peer_address"] = {"fqdn": peer_fqdn}
        else:
            d["peer_address"] = {"dynamic": {}}

        # Protocol version + per-version settings
        proto: dict = {}
        version = entry.findtext("protocol/version")
        if version:
            proto["version"] = version
        for ver in ("ikev1", "ikev2"):
            el = entry.find(f"protocol/{ver}")
            if el is None:
                continue
            ver_d: dict = {}
            cp = el.findtext("ike-crypto-profile")
            if cp:
                ver_d["ike_crypto_profile"] = cp
            dpd = el.find("dpd")
            if dpd is not None:
                ver_d["dpd"] = {"enable": dpd.findtext("enable") == "yes"}
            if ver_d:
                proto[ver] = ver_d
        if proto:
            d["protocol"] = proto

        # protocol-common
        pc = entry.find("protocol-common")
        if pc is not None:
            pc_d: dict = {}
            nat_trav = pc.find("nat-traversal")
            if nat_trav is not None:
                pc_d["nat_traversal"] = {"enable": nat_trav.findtext("enable") == "yes"}
            passive = pc.findtext("passive-mode")
            if passive is not None:
                pc_d["passive_mode"] = passive.strip().lower() == "yes"
            frag = pc.find("fragmentation")
            if frag is not None:
                pc_d["fragmentation"] = {"enable": frag.findtext("enable") == "yes"}
            if pc_d:
                d["protocol_common"] = pc_d

        # Capture local-address binding and certificate auth as writer metadata
        # (underscore-prefixed). These keys are stripped in writer.py before
        # the list is serialized to JSON.
        local_ip    = entry.findtext("local-address/ip") or ""
        local_iface = entry.findtext("local-address/interface") or ""
        if local_ip or local_iface:
            d["_local_ip"]    = local_ip
            d["_local_iface"] = local_iface
        if entry.find("authentication/certificate") is not None:
            d["_cert_auth"] = True

        out.append(d)
    return out


def export_ipsec_tunnels(network_root: Element | None) -> tuple[list[dict], list[str]]:
    if network_root is None:
        return [], []
    container = network_root.find("tunnel/ipsec")
    if container is None:
        return [], []
    out: list[dict] = []
    notes: list[str] = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}

        tunnel_iface = entry.findtext("tunnel-interface")
        if tunnel_iface:
            d["tunnel_interface"] = tunnel_iface

        for scm_key, xml_tag in (("anti_replay", "anti-replay"), ("copy_tos", "copy-tos")):
            raw = entry.findtext(xml_tag)
            if raw is not None:
                val = raw.strip().lower()
                if val in ("yes", "no"):
                    d[scm_key] = val == "yes"

        ak = entry.find("auto-key")
        if ak is not None:
            auto_key: dict = {}
            gws = [e.get("name", "") for e in ak.findall("ike-gateway/entry") if e.get("name")]
            if gws:
                auto_key["ike_gateway"] = [{"name": g} for g in gws]
            cp = ak.findtext("ipsec-crypto-profile")
            if cp:
                auto_key["ipsec_crypto_profile"] = cp
            proxy_ids = []
            for px in ak.findall("proxy-id/entry"):
                px_d: dict = {"name": px.get("name", "")}
                local = px.findtext("local")
                remote = px.findtext("remote")
                if local:
                    px_d["local"] = local
                if remote:
                    px_d["remote"] = remote
                proto_el = px.find("protocol")
                if proto_el is not None:
                    if proto_el.find("tcp") is not None:
                        px_d["protocol"] = {"tcp": {}}
                    elif proto_el.find("udp") is not None:
                        px_d["protocol"] = {"udp": {}}
                    # <any/> → omit protocol (SCM default = any)
                proxy_ids.append(px_d)
            if proxy_ids:
                auto_key["proxy_id"] = proxy_ids
            d["auto_key"] = auto_key

        tm = entry.find("tunnel-monitor")
        if tm is not None:
            dest_ip = (tm.findtext("destination-ip") or "").strip()
            if dest_ip:
                enable_text = (tm.findtext("enable") or "").strip().lower()
                tm_d: dict = {
                    "enable": enable_text != "no",
                    "destination_ip": dest_ip,
                }
                proxy_id = (tm.findtext("proxy-id") or "").strip()
                if proxy_id:
                    tm_d["proxy_id"] = proxy_id
                d["tunnel_monitor"] = tm_d
            else:
                notes.append(
                    f"IPsec tunnel '{name}' has a <tunnel-monitor> block without "
                    "<destination-ip>; SCM requires destination_ip on tunnel_monitor, "
                    "so tunnel_monitor was omitted from the export. Configure tunnel "
                    "monitoring with a destination IP in SCM after migration."
                )

        out.append(d)
    return out, notes


def export_interface_management_profiles(network_root: Element | None) -> list[dict]:
    """Locally-defined interface management profiles at network/profiles/interface-management-profile."""
    if network_root is None:
        return []
    container = network_root.find("profiles/interface-management-profile")
    if container is None:
        return []
    out = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        p: dict = {"name": name}
        for field in ("http", "https", "telnet", "ssh", "ping", "snmp"):
            if entry.find(field) is not None:
                p[field] = True
        for alias, tag in (("http_ocsp", "http-ocsp"), ("response_pages", "response-pages"),
                           ("userid_service", "userid-service"),
                           ("userid_syslog_listener_ssl", "userid-syslog-listener-ssl"),
                           ("userid_syslog_listener_udp", "userid-syslog-listener-udp")):
            if entry.find(tag) is not None:
                p[alias] = True
        permitted = [e.get("name", "") for e in entry.findall("permitted-ip/entry") if e.get("name")]
        if permitted:
            p["permitted_ip"] = permitted
        out.append(p)
    return out


def export_monitor_profiles(network_root: Element | None) -> list[dict]:
    """Locally-defined monitor profiles at network/profiles/monitor-profile.

    Used for IKE gateway / static-route path monitoring.
    """
    if network_root is None:
        return []
    container = network_root.find("profiles/monitor-profile")
    if container is None:
        return []
    out = []
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        p: dict = {"name": name}
        interval = _parse_int(
            entry.findtext("interval"),
            object_path=f"network/monitor_profiles/{name}",
            field="interval",
        )
        if interval is not None:
            p["interval"] = interval
        threshold = _parse_int(
            entry.findtext("threshold"),
            object_path=f"network/monitor_profiles/{name}",
            field="threshold",
        )
        if threshold is not None:
            p["threshold"] = threshold
        action = entry.findtext("action")
        if action:
            p["action"] = action
        out.append(p)
    return out


def export_loopback_interfaces(network_root: Element | None) -> tuple[list[dict], list[str]]:
    """Loopback interfaces: numbered units at interface/loopback/units/entry.

    Also detects the bare 'loopback' parent when it carries IPs or a management
    profile directly (no unit number). Exports it under a deterministic
    numbered name ('loopback.1', or the next free 'loopback.N' when .1 already
    exists as a numbered unit) and emits a migration note naming the rename.
    """
    if network_root is None:
        return [], []
    lo_root = network_root.find("interface/loopback")
    if lo_root is None:
        return [], []

    notes: list[str] = []
    out: list[dict] = []

    units = lo_root.find("units")
    parent_ips = [e.get("name", "") for e in lo_root.findall("ip/entry") if e.get("name")]
    parent_mgmt = lo_root.findtext("interface-management-profile")
    parent_comment = lo_root.findtext("comment")
    exported_name = bare_parent_interface_aliases(network_root).get("loopback")
    if exported_name:
        d: dict = {"name": exported_name}
        if parent_comment:
            d["comment"] = parent_comment
        if parent_mgmt:
            d["interface_management_profile"] = parent_mgmt
        if parent_ips:
            d["ip"] = [{"name": ip} for ip in parent_ips]
        out.append(d)
        collision = (
            f"collision with existing 'loopback.1'; deterministic next-free unit number assigned. "
            if exported_name != "loopback.1" else ""
        )
        notes.append(
            f"Bare 'loopback' parent interface (no unit number) normalized to '{exported_name}' "
            f"— {collision}IPs and management profile carried over. Verify unit assignment in SCM."
        )

    if units is not None:
        for entry in units.findall("entry"):
            name = entry.get("name", "")
            d = {"name": name}
            comment = entry.findtext("comment")
            if comment:
                d["comment"] = comment
            mtu = _parse_int(
                entry.findtext("mtu"),
                object_path=f"network/interfaces/loopback/{name}",
                field="mtu",
            )
            if mtu is not None:
                d["mtu"] = mtu
            mgmt = entry.findtext("interface-management-profile")
            if mgmt:
                d["interface_management_profile"] = mgmt
            ips = [e.get("name", "") for e in entry.findall("ip/entry") if e.get("name")]
            if ips:
                d["ip"] = [{"name": ip} for ip in ips]
            out.append(d)

    return out, notes


def export_tunnel_interfaces(network_root: Element | None) -> tuple[list[dict], list[str]]:
    """Tunnel interfaces: numbered units at interface/tunnel/units/entry.

    Also detects the bare 'tunnel' parent when it carries IPs or a management
    profile directly. Exports it under the deterministic next-free 'tunnel.N'
    name (without interface_management_profile, matching numbered tunnel.N
    units) and emits a migration note naming the rename.
    """
    if network_root is None:
        return [], []
    tun_root = network_root.find("interface/tunnel")
    if tun_root is None:
        return [], []

    notes: list[str] = []
    out: list[dict] = []

    units = tun_root.find("units")
    parent_ips = [e.get("name", "") for e in tun_root.findall("ip/entry") if e.get("name")]
    parent_comment = tun_root.findtext("comment")
    exported_name = bare_parent_interface_aliases(network_root).get("tunnel")
    if exported_name:
        d: dict = {"name": exported_name}
        if parent_comment:
            d["comment"] = parent_comment
        if parent_ips:
            d["ip"] = [{"name": ip} for ip in parent_ips]
        out.append(d)
        collision = (
            f"collision with existing 'tunnel.1'; deterministic next-free unit number assigned. "
            if exported_name != "tunnel.1" else ""
        )
        carried = "IPs carried over. " if parent_ips else ""
        notes.append(
            f"Bare 'tunnel' parent interface (no unit number) normalized to '{exported_name}' "
            f"— {collision}{carried}Verify unit assignment in SCM."
        )

    if units is not None:
        for entry in units.findall("entry"):
            name = entry.get("name", "")
            d = {"name": name}
            comment = entry.findtext("comment")
            if comment:
                d["comment"] = comment
            ips = [e.get("name", "") for e in entry.findall("ip/entry") if e.get("name")]
            if ips:
                d["ip"] = [{"name": ip} for ip in ips]
            out.append(d)

    return out, notes


def export_vlan_interfaces(network_root: Element | None) -> tuple[list[dict], list[str]]:
    """VLAN interfaces: numbered units at interface/vlan/units/entry.

    Also detects the bare 'vlan' parent when it carries IPs or a management
    profile directly. Exports it under the deterministic next-free 'vlan.N'
    name and emits a migration note naming the rename.
    """
    if network_root is None:
        return [], []
    vlan_root = network_root.find("interface/vlan")
    if vlan_root is None:
        return [], []

    notes: list[str] = []
    out: list[dict] = []

    units = vlan_root.find("units")
    parent_ips = [e.get("name", "") for e in vlan_root.findall("ip/entry") if e.get("name")]
    parent_mgmt = vlan_root.findtext("interface-management-profile")
    parent_comment = vlan_root.findtext("comment")
    exported_name = bare_parent_interface_aliases(network_root).get("vlan")
    if exported_name:
        d: dict = {"name": exported_name}
        if parent_comment:
            d["comment"] = parent_comment
        if parent_mgmt:
            d["interface_management_profile"] = parent_mgmt
        if parent_ips:
            d["ip"] = [{"name": ip} for ip in parent_ips]
        out.append(d)
        collision = (
            f"collision with existing 'vlan.1'; deterministic next-free unit number assigned. "
            if exported_name != "vlan.1" else ""
        )
        notes.append(
            f"Bare 'vlan' parent interface (no unit number) normalized to '{exported_name}' "
            f"— {collision}IPs and management profile carried over. Verify unit assignment in SCM."
        )

    if units is not None:
        for entry in units.findall("entry"):
            name = entry.get("name", "")
            d = {"name": name}
            comment = entry.findtext("comment")
            if comment:
                d["comment"] = comment
            mtu = _parse_int(
                entry.findtext("mtu"),
                object_path=f"network/interfaces/vlan/{name}",
                field="mtu",
            )
            if mtu is not None:
                d["mtu"] = mtu
            mgmt = entry.findtext("interface-management-profile")
            if mgmt:
                d["interface_management_profile"] = mgmt
            ips = [e.get("name", "") for e in entry.findall("ip/entry") if e.get("name")]
            if ips:
                d["ip"] = [{"name": ip} for ip in ips]
            out.append(d)

    return out, notes


def export_vlan_objects(network_root: Element | None) -> list[dict]:
    """VLAN objects: network/vlan/entry binds Layer2 members to an SVI.

    Distinct from export_vlan_interfaces, which exports the SVI units
    themselves (network/interface/vlan). Each object carries the SVI
    reference (virtual-interface/interface) and its Layer2 member list
    (interface/member). 'interfaces' is always present (possibly empty)
    so the shared member-reconciliation machinery applies uniformly.
    """
    if network_root is None:
        return []
    container = network_root.find("vlan")
    if container is None:
        return []
    out: list[dict] = []
    for entry in container.findall("entry"):
        d: dict = {"name": entry.get("name", "")}
        svi = entry.findtext("virtual-interface/interface")
        if svi:
            d["virtual_interface"] = svi
        d["interfaces"] = get_members(entry, "interface/member")
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_ethernet_interfaces(
    network_root: Element | None,
) -> tuple[list[dict], list[dict], list[str]]:
    """Return (parent_interfaces, layer3_subinterfaces, notes).

    Parent ethernet interfaces are pushed as layer3 mode with no IP.
    Subinterfaces (units) carry the IP/VLAN config and are pushed separately.

    An interface may also be configured as virtual-wire, ha, or tap mode
    instead of layer2/layer3. 'tap' maps directly to the SCM SDK's
    EthernetTap model. 'virtual-wire' and 'ha' have no SCM SDK equivalent
    (EthernetInterfaceCreateModel only supports layer2/layer3/tap), so those
    modes are tagged in the export for visibility and a migration note is
    emitted so the caller can surface a warning instead of migrating the
    interface silently as blank.
    """
    if network_root is None:
        return [], [], []
    container = network_root.find("interface/ethernet")
    if container is None:
        return [], [], []
    parents: list[dict] = []
    subinterfaces: list[dict] = []
    notes: list[str] = []

    for entry in container.findall("entry"):
        name = entry.get("name", "")
        layer3 = entry.find("layer3")
        layer2 = entry.find("layer2")
        virtual_wire = entry.find("virtual-wire")
        ha = entry.find("ha")
        tap = entry.find("tap")

        parent: dict = {"name": name}
        comment = entry.findtext("comment")
        if comment:
            parent["comment"] = comment

        if layer3 is not None:
            layer3_d: dict = {}
            ips = [e.get("name", "") for e in layer3.findall("ip/entry") if e.get("name")]
            if ips:
                layer3_d["ip"] = [{"name": ip} for ip in ips]
            dhcp_client = _export_dhcp_client(
                layer3, object_path=f"network/interfaces/ethernet/{name}"
            )
            if dhcp_client is not None:
                layer3_d["dhcp_client"] = dhcp_client
            mgmt_profile = layer3.findtext("interface-management-profile")
            if mgmt_profile:
                layer3_d["interface_management_profile"] = mgmt_profile
            lldp = _export_lldp(layer3)
            if lldp is not None:
                layer3_d["lldp"] = lldp
            notes.extend(_lldp_profile_notes(layer3, name))
            ndp_proxy = _export_ndp_proxy(layer3)
            if ndp_proxy is not None:
                layer3_d["ndp_proxy"] = ndp_proxy
            notes.extend(
                _unsupported_layer3_notes(layer3, name, "Ethernet", ("sdwan-link-settings",))
            )
            parent["layer3"] = layer3_d
            # pppoe is a sibling of layer3, not inside it: scm-mcp forwards
            # layer3 verbatim and the SDK requires a password we never export.
            pppoe, pppoe_notes = _export_pppoe(layer3, name)
            if pppoe is not None:
                parent["pppoe"] = pppoe
            notes.extend(pppoe_notes)

            for unit in layer3.findall("units/entry"):
                sub = _export_unit_base(
                    unit, name,
                    object_path_prefix="network/interfaces/ethernet_subinterfaces",
                )
                mtu = _parse_int(
                    unit.findtext("mtu"),
                    object_path=f"network/interfaces/ethernet_subinterfaces/{sub['name']}",
                    field="mtu",
                )
                if mtu is not None:
                    sub["mtu"] = mtu
                mgmt = unit.findtext("interface-management-profile")
                if mgmt:
                    sub["interface_management_profile"] = mgmt
                sub_ips = [e.get("name", "") for e in unit.findall("ip/entry") if e.get("name")]
                if sub_ips:
                    sub["ip"] = [{"name": ip} for ip in sub_ips]
                subinterfaces.append(sub)
        elif layer2 is not None:
            layer2_d: dict = {}
            lldp = _export_lldp(layer2)
            if lldp is not None:
                layer2_d["lldp"] = lldp
            notes.extend(_lldp_profile_notes(layer2, name))
            parent["layer2"] = layer2_d
        elif tap is not None:
            parent["tap"] = {}
        elif virtual_wire is not None:
            parent["virtual_wire"] = {}
            notes.append(
                f"Ethernet interface '{name}' is configured in virtual-wire mode. "
                "The SCM SDK's ethernet interface model has no virtual-wire equivalent "
                "(only layer2/layer3/tap are supported) — tagged as 'virtual_wire' in the "
                "export, but this cannot be pushed as-is and must be configured manually "
                "in SCM, including its vwire zone binding."
            )
        elif ha is not None:
            parent["ha"] = {}
            notes.append(
                f"Ethernet interface '{name}' is configured in HA mode. "
                "The SCM SDK's ethernet interface model has no HA equivalent "
                "(only layer2/layer3/tap are supported) — tagged as 'ha' in the export, "
                "but this cannot be pushed as-is and must be configured manually in SCM."
            )

        parents.append(parent)

    return parents, subinterfaces, notes


def export_layer2_subinterfaces(network_root: Element | None, itype: str) -> list[dict]:
    """Return L2 sub-interfaces from ``interface/<itype>`` (ethernet or aggregate-ethernet).

    Kept separate from ``ethernet_subinterfaces``/``aggregate_subinterfaces``,
    which downstream pushes as layer3 sub-interfaces.
    """
    if network_root is None:
        return []
    prefix = (
        "network/interfaces/ethernet_layer2_subinterfaces"
        if itype == "ethernet"
        else "network/interfaces/aggregate_layer2_subinterfaces"
    )
    subs: list[dict] = []
    for entry in network_root.findall(f"interface/{itype}/entry"):
        layer2 = entry.find("layer2")
        if layer2 is not None and entry.find("layer3") is None:
            subs.extend(
                _export_layer2_units(layer2, entry.get("name", ""), object_path_prefix=prefix)
            )
    return subs


def _export_layer2_units(
    layer2: Element, parent_name: str, *, object_path_prefix: str = "network/interfaces"
) -> list[dict]:
    """Return L2 sub-interfaces under ``<layer2><units>`` as {name, parent_interface, tag, comment}.

    L2 units carry no IP or management profile, so only the VLAN tag and
    comment are exported.
    """
    return [
        _export_unit_base(unit, parent_name, object_path_prefix=object_path_prefix)
        for unit in layer2.findall("units/entry")
    ]


def _export_unit_base(
    unit: Element, parent_name: str, *, object_path_prefix: str = "network/interfaces"
) -> dict:
    """Return the {name, parent_interface, tag, comment} fields shared by L2 and L3 units."""
    unit_name = unit.get("name", "")
    sub: dict = {"name": unit_name, "parent_interface": parent_name}
    tag = _parse_int(
        unit.findtext("tag"),
        object_path=f"{object_path_prefix}/{unit_name}",
        field="tag",
    )
    if tag is not None:
        sub["tag"] = tag
    sub_comment = unit.findtext("comment")
    if sub_comment:
        sub["comment"] = sub_comment
    return sub


def _export_dhcp_client(
    layer3: Element, *, object_path: str | None = None
) -> dict | None:
    """Return the ``dhcp_client`` block for a ``<layer3>`` element, or None.

    PAN-OS interfaces configured for DHCP addressing carry a
    ``<dhcp-client>`` element under ``<layer3>`` with no ``<ip>`` entries.
    Without reading it, the exported ``layer3`` dict comes out empty —
    indistinguishable from an interface with no addressing configured at
    all — and the interface silently loses its DHCP assignment downstream.
    """
    dhcp_el = layer3.find("dhcp-client")
    if dhcp_el is None:
        return None
    dhcp: dict = {}
    create_default_route = dhcp_el.findtext("create-default-route")
    if create_default_route is not None:
        dhcp["create_default_route"] = create_default_route == "yes"
    default_route_metric = _parse_int(
        dhcp_el.findtext("default-route-metric"),
        object_path=object_path,
        field="dhcp-client/default-route-metric",
    )
    if default_route_metric is not None:
        dhcp["default_route_metric"] = default_route_metric
    return dhcp


def _export_lldp(layer_el: Element) -> dict | None:
    """Return the ``lldp`` block for a ``<layer2>``/``<layer3>`` element, or None.

    Only ``lldp/enable`` is read: the SCM SDK's ``LldpConfig`` has a single
    ``enable`` field (extra=forbid). A ``lldp/profile`` reference is reported
    separately by ``_lldp_profile_notes``.
    """
    lldp_el = layer_el.find("lldp")
    if lldp_el is None:
        return None
    lldp: dict = {}
    enable = lldp_el.findtext("enable")
    if enable is not None:
        lldp["enable"] = enable == "yes"
    return lldp


def _export_ndp_proxy(layer3: Element) -> dict | None:
    """Return the ``ndp_proxy`` block for a ``<layer3>`` element, or None.

    The SCM SDK's ``NdpProxyConfig`` (EthernetLayer3.ndp_proxy) has a single
    ``enabled`` field (extra=forbid), mirroring PAN-OS ``ndp-proxy/enabled``.
    The aggregate layer3 model has no ndp_proxy field, so AE ports warn
    instead — see ``_unsupported_layer3_notes``.
    """
    ndp_el = layer3.find("ndp-proxy")
    if ndp_el is None:
        return None
    ndp: dict = {}
    enabled = ndp_el.findtext("enabled")
    if enabled is not None:
        ndp["enabled"] = enabled == "yes"
    return ndp


def _unsupported_layer3_notes(
    layer3: Element, name: str, kind: str, tags: tuple[str, ...]
) -> list[str]:
    """Return one migration note per present-but-unsupported layer3 tag.

    ``kind`` is 'Ethernet' or 'Aggregate'; ``tags`` is the explicit allow-list
    of per-port settings the corresponding SCM SDK layer3 model cannot carry
    (pan-scm-sdk 0.14.0 has no sdwan field on either model, and no ndp_proxy
    on AggregateLayer3). Naming the port and field keeps the drop visible
    instead of silent (#59 criterion 3).
    """
    notes: list[str] = []
    for tag in tags:
        if layer3.find(tag) is not None:
            notes.append(
                f"{kind} interface '{name}' has '{tag}' configured. "
                f"The SCM SDK's {kind.lower()} interface layer3 model has no "
                f"'{tag}' equivalent — it was not exported and must be "
                "configured manually in SCM."
            )
    return notes


_PPPOE_AUTH_METHODS = ("CHAP", "PAP", "auto")


def _export_pppoe(layer3_el: Element, port_name: str) -> tuple[dict | None, list[str]]:
    """Return (``pppoe`` block, notes) for an ethernet ``<layer3>``, or (None, []).

    Explicit allow-list matching the SCM SDK's ``PppoeConfig``. The secret
    child is never read: children are iterated by tag and that one is skipped
    before its text is touched. Whenever ``<pppoe>`` exists, exactly one
    re-enter note is emitted; any other unknown child gets a note naming it.
    """
    pppoe_el = layer3_el.find("pppoe")
    if pppoe_el is None:
        return None, []
    notes = [
        f"Ethernet interface '{port_name}' has PPPoE configured. The PPPoE "
        "password is never read or exported — re-enter PPPoE password for "
        f"{port_name} manually in SCM."
    ]
    pppoe: dict = {}
    for child in pppoe_el:
        tag = child.tag
        if tag == "password":
            continue  # never read; covered by the re-enter note above
        if tag == "enable":
            pppoe["enable"] = (child.text or "").strip() == "yes"
        elif tag == "username":
            if child.text and child.text.strip():
                pppoe["username"] = child.text.strip()
        elif tag == "authentication":
            auth = (child.text or "").strip()
            if auth in _PPPOE_AUTH_METHODS:
                pppoe["authentication"] = auth
            elif auth:
                notes.append(
                    f"Ethernet interface '{port_name}' PPPoE authentication "
                    f"'{auth}' has no SCM equivalent (CHAP/PAP/auto) — not "
                    "exported; set it manually in SCM."
                )
        elif tag == "static-address":
            ip = child.findtext("ip")
            if ip:
                pppoe["static_address"] = {"ip": ip}
        elif tag == "default-route-metric":
            metric = _parse_int(
                child.text,
                object_path=f"network/interfaces/ethernet/{port_name}",
                field="pppoe/default-route-metric",
            )
            if metric is not None:
                pppoe["default_route_metric"] = metric
        elif tag == "access-concentrator":
            if child.text and child.text.strip():
                pppoe["access_concentrator"] = child.text.strip()
        elif tag == "service":
            if child.text and child.text.strip():
                pppoe["service"] = child.text.strip()
        elif tag == "passive":
            enable = child.findtext("enable")
            if enable is not None:
                pppoe["passive"] = {"enable": enable == "yes"}
        else:
            notes.append(
                f"Ethernet interface '{port_name}' has PPPoE setting '<{tag}>' "
                "with no SCM equivalent — not exported; configure it manually in SCM."
            )
    return pppoe, notes


def _lldp_profile_notes(layer_el: Element, name: str) -> list[str]:
    """Return a migration note if an ethernet port references an LLDP profile."""
    profile = layer_el.findtext("lldp/profile")
    if not profile:
        return []
    return [
        f"Ethernet interface '{name}' references LLDP profile '{profile}'. "
        "The SCM SDK's per-interface LLDP config only supports 'enable' — the "
        "LLDP enable flag was exported, but the profile binding must be "
        "re-applied manually in SCM (the profile object itself is exported "
        "separately)."
    ]


def _aggregate_lldp_notes(layer_el: Element, name: str) -> list[str]:
    """Return a migration note if an AE port has LLDP config (no SCM field)."""
    lldp_el = layer_el.find("lldp")
    if lldp_el is None:
        return []
    enable = lldp_el.findtext("enable")
    profile = lldp_el.findtext("profile")
    detail = f"enable={enable!r}" if enable is not None else "no enable flag"
    if profile:
        detail += f", profile '{profile}'"
    return [
        f"Aggregate interface '{name}' has LLDP configured ({detail}). "
        "The SCM SDK's aggregate interface model has no LLDP field — it was "
        "not exported and must be configured manually in SCM."
    ]


def export_aggregate_interfaces(
    network_root: Element | None,
) -> tuple[list[dict], list[dict], list[str]]:
    """Return (parent_ae_interfaces, layer3_subinterfaces, notes).

    Parent aggregate interfaces (ae1, ae2…) are pushed as $ae-N variables.
    Subinterfaces (ae1.1, ae1.2…) carry IP/VLAN config and are pushed separately.

    An AE interface may also be configured as virtual-wire, ha, or tap mode
    instead of layer2/layer3, exactly like a physical ethernet interface. Unlike
    the ethernet interface SCM SDK model — which has a dedicated ``tap`` field —
    the aggregate interface SDK model (``AggregateInterfaceBaseModel``) only
    supports ``layer2``/``layer3``; it has no ``tap`` field at all. So for AE
    interfaces, virtual-wire, ha, *and* tap all have no SCM SDK equivalent and
    are tagged in the export for visibility, each emitting a migration note so
    the caller can surface a warning instead of migrating the interface
    silently as blank.
    """
    if network_root is None:
        return [], [], []
    container = network_root.find("interface/aggregate-ethernet")
    if container is None:
        return [], [], []
    parents: list[dict] = []
    subinterfaces: list[dict] = []
    notes: list[str] = []

    for entry in container.findall("entry"):
        name = entry.get("name", "")
        layer3 = entry.find("layer3")
        layer2 = entry.find("layer2")
        virtual_wire = entry.find("virtual-wire")
        ha = entry.find("ha")
        tap = entry.find("tap")

        parent: dict = {"name": name}
        comment = entry.findtext("comment")
        if comment:
            parent["comment"] = comment

        if layer3 is not None:
            layer3_d: dict = {}
            ips = [e.get("name", "") for e in layer3.findall("ip/entry") if e.get("name")]
            if ips:
                layer3_d["ip"] = [{"name": ip} for ip in ips]
            dhcp_client = _export_dhcp_client(
                layer3, object_path=f"network/interfaces/aggregate/{name}"
            )
            if dhcp_client is not None:
                layer3_d["dhcp_client"] = dhcp_client
            mgmt_profile = layer3.findtext("interface-management-profile")
            if mgmt_profile:
                layer3_d["interface_management_profile"] = mgmt_profile
            notes.extend(_aggregate_lldp_notes(layer3, name))
            notes.extend(
                _unsupported_layer3_notes(
                    layer3, name, "Aggregate", ("ndp-proxy", "sdwan-link-settings")
                )
            )
            if layer3.find("pppoe") is not None:
                notes.append(
                    f"Aggregate interface '{name}' has PPPoE configured. The SCM "
                    "SDK's aggregate interface model has no PPPoE field — it was "
                    "not exported and must be configured manually in SCM "
                    "(including re-entering the PPPoE password)."
                )
            parent["layer3"] = layer3_d

            for unit in layer3.findall("units/entry"):
                sub = _export_unit_base(
                    unit, name,
                    object_path_prefix="network/interfaces/aggregate_subinterfaces",
                )
                mtu = _parse_int(
                    unit.findtext("mtu"),
                    object_path=f"network/interfaces/aggregate_subinterfaces/{sub['name']}",
                    field="mtu",
                )
                if mtu is not None:
                    sub["mtu"] = mtu
                mgmt = unit.findtext("interface-management-profile")
                if mgmt:
                    sub["interface_management_profile"] = mgmt
                sub_ips = [e.get("name", "") for e in unit.findall("ip/entry") if e.get("name")]
                if sub_ips:
                    sub["ip"] = [{"name": ip} for ip in sub_ips]
                subinterfaces.append(sub)
        elif layer2 is not None:
            parent["layer2"] = {}
            notes.extend(_aggregate_lldp_notes(layer2, name))
        elif tap is not None:
            parent["tap"] = {}
            notes.append(
                f"Aggregate interface '{name}' is configured in tap mode. "
                "The SCM SDK's aggregate interface model has no tap equivalent "
                "(only layer2/layer3 are supported — unlike the ethernet interface "
                "model, which has a dedicated tap field) — tagged as 'tap' in the "
                "export, but this cannot be pushed as-is and must be configured "
                "manually in SCM."
            )
        elif virtual_wire is not None:
            parent["virtual_wire"] = {}
            notes.append(
                f"Aggregate interface '{name}' is configured in virtual-wire mode. "
                "The SCM SDK's aggregate interface model has no virtual-wire "
                "equivalent (only layer2/layer3 are supported) — tagged as "
                "'virtual_wire' in the export, but this cannot be pushed as-is and "
                "must be configured manually in SCM, including its vwire zone "
                "binding."
            )
        elif ha is not None:
            parent["ha"] = {}
            notes.append(
                f"Aggregate interface '{name}' is configured in HA mode. "
                "The SCM SDK's aggregate interface model has no HA equivalent "
                "(only layer2/layer3 are supported) — tagged as 'ha' in the "
                "export, but this cannot be pushed as-is and must be configured "
                "manually in SCM."
            )

        parents.append(parent)

    return parents, subinterfaces, notes


_DECRYPTION_RULE_TYPE_MAP = {
    "ssl-forward-proxy":      "ssl_forward_proxy",
    "ssl-inbound-inspection": "ssl_inbound_inspection",
    "ssl-no-proxy":           "ssl_no_proxy",
    "ssh-proxy":              "ssh_proxy",
}


def export_decryption_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    """Export SSL/TLS decryption policy rules."""
    out = []
    container = _find_rules_container(vsys_root, "decryption", rulebase)
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        action = rule.findtext("action") or "no-decrypt"
        src_zones = get_members(rule, "from/member")
        dst_zones = get_members(rule, "to/member")
        src_addrs = get_members(rule, "source/member")
        dst_addrs = get_members(rule, "destination/member")
        src_users = get_members(rule, "source-user/member")
        categories = get_members(rule, "category/member")
        services = get_members(rule, "service/member")
        profile = rule.findtext("profile") or ""
        desc = rule.findtext("description") or ""
        log_setting = rule.findtext("log-setting") or ""
        log_fail = rule.findtext("log-fail")
        log_success = rule.findtext("log-success")
        disabled = rule.findtext("disabled") == "yes"
        tags = get_members(rule, "tag/member")

        # PAN-OS <type> element maps to SCM type dict
        # e.g. ssl-forward-proxy → {"ssl_forward_proxy": {}}
        rule_type_el = rule.find("type")
        rule_type: dict | None = None
        unsupported: list[str] = []
        if rule_type_el is not None:
            # The type element may be a text value or a child element tag
            type_text = rule_type_el.text or ""
            type_child = next(iter(rule_type_el), None)
            raw_type = type_child.tag if type_child is not None else type_text.strip()
            if raw_type:
                scm_type_key = _DECRYPTION_RULE_TYPE_MAP.get(raw_type)
                if scm_type_key is not None:
                    rule_type = {scm_type_key: {}}
                else:
                    unsupported.append(f"type ({raw_type})")

        d: dict = {
            "name": name,
            "action": action,
            "from": src_zones or ["any"],
            "to": dst_zones or ["any"],
            "source": src_addrs or ["any"],
            "destination": dst_addrs or ["any"],
            "source_user": src_users or ["any"],
            "category": categories or ["any"],
            "service": services or ["any"],
        }
        if rule_type:
            d["type"] = rule_type
        if profile:
            d["profile"] = profile
        if disabled:
            d["disabled"] = True
        if tags:
            d["tag"] = tags
        if desc:
            d["description"] = desc
        if log_setting and log_setting != "Panorama":
            d["log_setting"] = log_setting
        if log_fail is not None:
            d["log_fail"] = log_fail.strip().lower() == "yes"
        if log_success is not None:
            d["log_success"] = log_success.strip().lower() == "yes"
        _note_unsupported(d, unsupported)
        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


def export_authentication_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    """Export authentication policy rules."""
    out = []
    container = _find_rules_container(vsys_root, "authentication", rulebase)
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        src_zones = get_members(rule, "from/member")
        dst_zones = get_members(rule, "to/member")
        src_addrs = get_members(rule, "source/member")
        dst_addrs = get_members(rule, "destination/member")
        src_users = get_members(rule, "source-user/member")
        categories = get_members(rule, "category/member")
        services = get_members(rule, "service/member")
        auth_profile = rule.findtext("authentication-enforcement") or ""
        desc = rule.findtext("description") or ""
        log_setting = rule.findtext("log-setting") or ""
        disabled = rule.findtext("disabled") == "yes"
        tags = get_members(rule, "tag/member")
        timeout = rule.findtext("timeout")

        d: dict = {
            "name": name,
            "from": src_zones or ["any"],
            "to": dst_zones or ["any"],
            "source": src_addrs or ["any"],
            "destination": dst_addrs or ["any"],
            "source_user": src_users or ["any"],
            "category": categories or ["any"],
            "service": services or ["any"],
        }
        if auth_profile:
            d["authentication_enforcement"] = auth_profile
        if disabled:
            d["disabled"] = True
        if tags:
            d["tag"] = tags
        if desc:
            d["description"] = desc
        if log_setting and log_setting != "Panorama":
            d["log_setting"] = log_setting
        parsed_timeout = _parse_int(
            timeout,
            object_path=f"policy/authentication_rules/{name}",
            field="timeout",
        )
        if parsed_timeout is not None:
            d["timeout"] = parsed_timeout
        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


def export_pbf_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    """Export policy-based forwarding rules.

    PAN-OS PBF source zones live under ``from/zone/member`` (same path the
    viewer reads), not the flat ``from/member`` used by security/NAT rules.
    SCM PbfRule.from_ is a nested ``{"zone": [...]}`` model and has no ``to``.
    """
    out = []
    container = _find_rules_container(vsys_root, "pbf", rulebase)
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        # Viewer: parsers/pbf.py and parsers/_data.py::get_pbf_rules
        src_zones = get_members(rule, "from/zone/member")
        src_addrs = get_members(rule, "source/member")
        dst_addrs = get_members(rule, "destination/member")
        apps = get_members(rule, "application/member")
        services = get_members(rule, "service/member")
        desc = rule.findtext("description") or ""
        disabled = rule.findtext("disabled") == "yes"
        tags = get_members(rule, "tag/member")

        # Determine action: forward, discard, or no-pbf
        action: dict = {}
        fwd = rule.find("action/forward")
        if fwd is not None:
            nexthop_ip = fwd.findtext("nexthop/ip-address")
            egress_iface = fwd.findtext("egress-interface")
            fwd_d: dict = {}
            if egress_iface:
                fwd_d["egress_interface"] = egress_iface
            if nexthop_ip:
                fwd_d["nexthop"] = {"ip_address": nexthop_ip}
            action = {"forward": fwd_d}
        elif rule.find("action/discard") is not None:
            action = {"discard": {}}
        elif rule.find("action/no-pbf") is not None:
            action = {"no_pbf": {}}

        d: dict = {
            "name": name,
            "from_": {"zone": src_zones} if src_zones else {"zone": ["any"]},
            "source": src_addrs or ["any"],
            "destination": dst_addrs or ["any"],
            "application": apps or ["any"],
            "service": services or ["any"],
        }
        if action:
            d["action"] = action
        if disabled:
            d["disabled"] = True
        if tags:
            d["tag"] = tags
        if desc:
            d["description"] = desc
        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


def export_app_override_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    """Export application override policy rules.

    The SCM AppOverrideRuleBaseModel models from_/to_ as flat List[str]
    aliased "from"/"to" — unlike PbfRule.from_, which is a nested {"zone": [...]}
    model — so the zone lists are emitted flat, like authentication rules.
    """
    out = []
    container = _find_rules_container(
        vsys_root, "application-override", rulebase, legacy_fallback=True
    )
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        src_zones = get_members(rule, "from/member")
        dst_zones = get_members(rule, "to/member")
        src_addrs = get_members(rule, "source/member")
        dst_addrs = get_members(rule, "destination/member")
        application = rule.findtext("application") or ""
        port = rule.findtext("port") or ""
        protocol = rule.findtext("protocol") or ""
        desc = rule.findtext("description") or ""
        disabled = rule.findtext("disabled") == "yes"
        tags = get_members(rule, "tag/member")

        d: dict = {
            "name": name,
            "application": application,
            "port": port,
            "protocol": protocol,
            "source": src_addrs or ["any"],
            "destination": dst_addrs or ["any"],
            "from": src_zones or ["any"],
            "to": dst_zones or ["any"],
        }
        if disabled:
            d["disabled"] = True
        if tags:
            d["tag"] = tags
        if desc:
            d["description"] = desc
        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


def export_qos_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    """Export QoS policy rules.

    SCM QoS rule model only supports name, description, action, schedule,
    and dscp_tos. Match criteria (from/to/source/destination/app/service)
    are not supported in SCM and are silently dropped.
    """
    out = []
    container = _find_rules_container(vsys_root, "qos", rulebase)
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        desc = rule.findtext("description") or ""
        schedule = rule.findtext("schedule") or ""

        # SCM action: {"class": "1"} through {"class": "8"}
        qos_class = rule.findtext("action/class") or ""
        action: dict = {}
        if qos_class:
            action = {"class": qos_class}

        d: dict = {"name": name}
        if action:
            d["action"] = action
        if desc:
            d["description"] = desc
        if schedule:
            d["schedule"] = schedule
        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


def export_nat_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    out = []
    container = _find_rules_container(
        vsys_root, "nat", rulebase, legacy_fallback=True
    )
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        disabled = rule.findtext("disabled") == "yes"
        nat_type = rule.findtext("nat-type") or "ipv4"
        src_zones = get_members(rule, "from/member")
        dst_zones = get_members(rule, "to/member")
        src_addrs = get_members(rule, "source/member")
        dst_addrs = get_members(rule, "destination/member")
        # Same read path as the viewer (parsers/nat.py, _data.py): the rule's
        # destination-interface binding, surfaced as a Dst Interface column.
        # SCM NatRuleBaseModel.to_interface carries it ("Destination interface
        # of the original packet", pan-scm-sdk 0.14.0).
        to_interface = rule.findtext("to-interface")
        service = rule.findtext("service") or "any"
        desc = rule.findtext("description") or ""
        tags = get_members(rule, "tag/member")
        unsupported: list[str] = []
        src_translation = _extract_source_translation(rule, unsupported)
        dst_translation = _extract_destination_translation(rule)

        d: dict = {
            "name": name,
            "nat_type": nat_type,
            "source_zone": src_zones or ["any"],
            "destination_zone": dst_zones or ["any"],
            "source": src_addrs or ["any"],
            "destination": dst_addrs or ["any"],
            "service": service,
        }
        if to_interface:
            d["to_interface"] = to_interface
        if disabled:
            d["disabled"] = True
        if src_translation:
            d["source_translation"] = src_translation
        if dst_translation:
            d["destination_translation"] = dst_translation
        if desc:
            d["description"] = desc
        if tags:
            d["tag"] = tags
        _note_unsupported(d, unsupported)
        if rulebase is not None:
            d["rulebase"] = rulebase
        out.append(d)
    return out


# ── Security Profiles (Chunk 2) ───────────────────────────────────────────────

def _snake_keys(value):
    """Recursively rewrite PAN-OS dashed dict keys to snake_case."""
    if isinstance(value, dict):
        return {k.replace("-", "_"): _snake_keys(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_snake_keys(v) for v in value]
    return value


# Valid PAN-OS / SCM one-of action child tags per security-profile context.
_ANTI_SPYWARE_ACTIONS = frozenset({
    "default", "allow", "alert", "drop",
    "reset-client", "reset-server", "reset-both", "block-ip",
})
_DNS_SECURITY_LIST_ACTIONS = frozenset({
    "alert", "allow", "block", "sinkhole",
})
_ZONE_PROTECTION_SCAN_ACTIONS = frozenset({
    "allow", "alert", "block", "block-ip",
})


def _parse_profile_action(
    action_el: Element | None,
    allowed: frozenset[str] | set[str],
    *,
    object_path: str | None = None,
    field_prefix: str = "action",
) -> tuple[dict, str | None]:
    """Parse a PAN-OS one-of action container into the SDK's snake_case shape.

    Only child tags listed in ``allowed`` are accepted; any unexpected first
    child tag is dropped and returned as the second tuple element so callers
    can record a migration note instead of emitting an arbitrary dict key.

    Simple actions are empty containers (<action><drop/></action> -> {"drop": {}});
    block-ip carries track-by/duration sub-fields. Used by anti-spyware rules /
    threat exceptions, DNS security lists and zone-protection scan entries.
    """
    if action_el is None:
        return {}, None
    for child in action_el:
        if child.tag not in allowed:
            return {}, child.tag
        if child.tag == "block-ip":
            block: dict = {}
            track_by = child.findtext("track-by")
            if track_by:
                block["track_by"] = track_by
            duration = _parse_int(
                child.findtext("duration"),
                object_path=object_path,
                field=f"{field_prefix}/block-ip/duration",
            )
            if duration is not None:
                block["duration"] = duration
            return {"block_ip": block}, None
        return {child.tag.replace("-", "_"): {}}, None
    return {}, None


def _parse_flag_block(el: Element, allowed: set[str], *, keep_no: bool = False,
                      nested: dict[str, set[str]] | None = None,
                      ignore: set[str] | None = None) -> tuple[dict, list[str]]:
    """Parse a PAN-OS block of yes/no flags into snake_case booleans.

    Only flags in ``allowed`` (the ones the SCM CreateModel accepts) are
    exported; ``nested`` maps sub-object tags to their own allowed sets.
    ``ignore`` lists tags the caller exports elsewhere (e.g. URL category
    lists), so they are not misreported as unsupported.
    Returns (flags, unsupported) where unsupported lists active 'yes' tags
    with no SCM representation — callers surface them as migration notes so
    content is never dropped silently.

    By default only 'yes' flags are exported: False is the SDK default for
    these blocks and scm-mcp drops falsy content on push. ``keep_no=True``
    is for blocks where the SDK default is True (decryption protocol
    settings), so an explicit 'no' must survive as False.
    """
    out: dict = {}
    unsupported: list[str] = []
    for child in el:
        tag = child.tag
        if ignore and tag in ignore:
            continue
        if nested and tag in nested:
            sub, sub_unsup = _parse_flag_block(child, nested[tag], keep_no=keep_no)
            if sub:
                out[tag.replace("-", "_")] = sub
            unsupported.extend(f"{tag}/{u}" for u in sub_unsup)
        elif len(child):
            unsupported.append(tag)
        elif child.text == "yes":
            if tag in allowed:
                out[tag.replace("-", "_")] = True
            else:
                unsupported.append(tag)
        elif keep_no and child.text == "no" and tag in allowed:
            out[tag.replace("-", "_")] = False
    return out, unsupported


def _xml_to_dict(el: Element) -> dict:
    """Generic recursive XML -> snake_case dict for free-form SDK Dict fields.

    Used where the SDK models a block as Dict[str, Any] (zone-protection
    ipv6, URL credential-enforcement ip-user mode): every child is preserved,
    yes/no leaves become booleans, everything else stays text.
    """
    out: dict = {}
    for child in el:
        key = child.tag.replace("-", "_")
        if len(child):
            out[key] = _xml_to_dict(child)
        elif child.text == "yes":
            out[key] = True
        elif child.text == "no":
            out[key] = False
        elif child.text:
            out[key] = child.text
    return out


def _unsupported_tags(entry: Element, tags: tuple[str, ...]) -> list[str]:
    """Present-and-active PAN-OS tags that have no SCM representation.

    Containers count when they have content; yes/no flags only when 'yes'.
    """
    found = []
    for tag in tags:
        el = entry.find(tag)
        if el is not None and (len(el) or (el.text or "").strip() == "yes"):
            found.append(tag)
    return found


def _note_unsupported(obj: dict, unsupported: list[str]) -> None:
    if unsupported:
        obj.setdefault("_migration_notes", []).append(
            f"no SCM representation for: {', '.join(unsupported)} — recreate manually"
        )


def export_anti_spyware_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export anti-spyware profiles with full rule/exception content (issue #67).

    Shape mirrors pan-scm-sdk AntiSpywareProfileCreateModel. Legacy
    botnet-domains and disable-override have no SCM representation and are
    surfaced as migration notes instead of being dropped silently.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/spyware"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        unsupported: list[str] = []
        rules = []
        for rule_el in entry.findall("rules/entry"):
            # SCM requires severity/category per rule; PAN-OS defaults are 'any'.
            rule: dict = {
                "name": rule_el.get("name", ""),
                "severity": get_members(rule_el, "severity/member") or ["any"],
                "category": rule_el.findtext("category") or "any",
                "threat_name": rule_el.findtext("threat-name") or "any",
            }
            pc = rule_el.findtext("packet-capture")
            if pc:
                rule["packet_capture"] = pc
            action, unknown_action = _parse_profile_action(
                rule_el.find("action"),
                _ANTI_SPYWARE_ACTIONS,
                object_path=f"security_profiles/anti_spyware/{name}",
                field_prefix=f"rules/{rule['name']}/action",
            )
            if action:
                rule["action"] = action
            elif unknown_action is not None:
                unsupported.append(f"rules/{rule['name']}/action ({unknown_action})")
            rules.append(rule)
        if rules:
            d["rules"] = rules
        exceptions = []
        for te in entry.findall("threat-exception/entry"):
            # SCM requires packet_capture; PAN-OS default is 'disable'.
            t: dict = {
                "name": te.get("name", ""),
                "packet_capture": te.findtext("packet-capture") or "disable",
            }
            action, unknown_action = _parse_profile_action(
                te.find("action"),
                _ANTI_SPYWARE_ACTIONS,
                object_path=f"security_profiles/anti_spyware/{name}",
                field_prefix=f"threat-exception/{t['name']}/action",
            )
            if action:
                t["action"] = action
            elif unknown_action is not None:
                unsupported.append(f"threat-exception/{t['name']}/action ({unknown_action})")
            exempt = [{"name": e.get("name", "")} for e in te.findall("exempt-ip/entry")]
            if exempt:
                t["exempt_ip"] = exempt
            notes = te.findtext("notes")
            if notes:
                t["notes"] = notes
            exceptions.append(t)
        if exceptions:
            d["threat_exception"] = exceptions
        mica = []
        for m in entry.findall("mica-engine-spyware-enabled/entry"):
            mica.append({
                "name": m.get("name", ""),
                # PAN-OS default when the element is absent (codegen spec).
                "inline_policy_action": m.findtext("inline-policy-action") or "alert",
            })
        if mica:
            d["mica_engine_spyware_enabled"] = mica
        if entry.findtext("cloud-inline-analysis") == "yes":
            d["cloud_inline_analysis"] = True
        for src, dst in (("inline-exception-edl-url", "inline_exception_edl_url"),
                         ("inline-exception-ip-address", "inline_exception_ip_address")):
            members = get_members(entry, f"{src}/member")
            if members:
                d[dst] = members
        unsupported.extend(_unsupported_tags(entry, ("botnet-domains", "disable-override")))
        _note_unsupported(d, unsupported)
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


_DEFAULT_WILDFIRE_RULE = {
    "name": "default", "direction": "both",
    "application": ["any"], "file_type": ["any"],
    "analysis": "public-cloud",
}


def list_antivirus_profile_names(vsys_root, shared_root=None) -> list[str]:
    """Names of PAN-OS Antivirus profiles (``profiles/virus``), sorted.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both listed, like the other shared-merged
    exporters (no dedupe).
    """
    return sorted(
        (e.get("name", "")
         for e, _ in iter_entries(vsys_root, shared_root, "profiles/virus")),
        key=str.lower,
    )


def list_wildfire_profile_names(vsys_root, shared_root=None) -> list[str]:
    """Names of PAN-OS WildFire Analysis profiles (``profiles/wildfire-analysis``), sorted.

    Companion to ``list_antivirus_profile_names`` for reconciling the #65
    collision policy in the migration warning: a virus entry whose name is
    also listed here is skipped by ``export_wildfire_antivirus_profiles``
    (the WildFire definition wins), so it is NOT exported with a default
    WildFire rule (#108).

    Merges vsys and shared scopes (vsys entries first, issue #107), same as
    ``list_antivirus_profile_names``, so the set-difference reconciliation
    stays accurate for shared collisions. Same-name entries in both scopes
    are both listed (no dedupe).
    """
    return sorted(
        (e.get("name", "")
         for e, _ in iter_entries(vsys_root, shared_root, "profiles/wildfire-analysis")),
        key=str.lower,
    )


def export_wildfire_antivirus_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export WildFire and Antivirus profiles for SCM's combined profile type.

    PAN-OS keeps Antivirus (``profiles/virus``) and WildFire Analysis
    (``profiles/wildfire-analysis``) as separate profile types; SCM has a single
    "WildFire and Antivirus" profile. WildFire profiles are exported with their
    rules (name, direction, analysis, app, file_type). Antivirus profiles are
    exported by name and description with a default WildFire rule — SCM has no
    field for the per-decoder antivirus actions, so those are reported by the
    caller as a manual review item. If a name exists in both, the WildFire
    definition wins.

    Merges vsys and shared scopes (vsys entries first, issue #107). The
    WildFire-wins collision policy applies across scopes: a virus entry whose
    name matches any wildfire-analysis entry (vsys or shared) is skipped.
    Same-name wildfire entries in both scopes are both kept, like the other
    shared-merged exporters (no dedupe).

    SCM WildfireAvProfileCreateModel requires at least one rule; a default is added if none found.
    """
    out = []
    wildfire_entries = [
        entry for entry, _ in
        iter_entries(vsys_root, shared_root, "profiles/wildfire-analysis")
    ]
    wildfire_names = {entry.get("name", "") for entry in wildfire_entries}
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/virus"):
        name = entry.get("name", "")
        if name in wildfire_names:
            continue
        d: dict = {"name": name, "rules": [dict(_DEFAULT_WILDFIRE_RULE)]}
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        out.append(d)
    for entry in wildfire_entries:
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        rules = []
        for rule_el in entry.findall("rules/entry"):
            rule: dict = {
                "name": rule_el.get("name", "default"),
                "direction": rule_el.findtext("direction") or "both",
            }
            apps = get_members(rule_el, "application/member")
            ftypes = get_members(rule_el, "file-type/member")
            analysis = rule_el.findtext("analysis") or ""
            if apps:
                rule["application"] = apps
            if ftypes:
                rule["file_type"] = ftypes
            if analysis:
                rule["analysis"] = analysis
            rules.append(rule)
        if not rules:
            rules = [dict(_DEFAULT_WILDFIRE_RULE)]
        d: dict = {"name": name, "rules": rules}
        if desc:
            d["description"] = desc
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_vulnerability_protection_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export vulnerability protection profiles including rules.

    SCM requires: name, severity, host, cve, vendor_id, category, threat_name per rule.
    A default rule is added if none found. Complex action fields are skipped — review in SCM.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    """
    _DEFAULT_VULN_RULE = {
        "name": "default", "severity": ["any"], "host": "any",
        "cve": ["any"], "vendor_id": ["any"], "category": "any", "threat_name": "any",
    }
    # SCM SDK VulnerabilityProfileCategory enum — values outside this set map to "any"
    _VALID_VULN_CATEGORIES = {
        "any", "brute-force", "code-execution", "code-obfuscation", "command-execution",
        "dos", "exploit-kit", "info-leak", "insecure-credentials", "overflow",
        "phishing", "protocol-anomaly", "scan", "sql-injection",
    }
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/vulnerability"):
        name = entry.get("name", "").replace(" ", "-")
        desc = entry.findtext("description") or ""
        rules = []
        for rule_el in entry.findall("rules/entry"):
            rule_name = rule_el.get("name", "default")
            severities = get_members(rule_el, "severity/member")
            host = rule_el.findtext("host") or "any"
            cves = get_members(rule_el, "cve/member")
            vendor_ids = get_members(rule_el, "vendor-id/member")
            category = rule_el.findtext("category") or "any"
            if category not in _VALID_VULN_CATEGORIES:
                category = "any"
            threat_name = rule_el.findtext("threat-name") or "any"
            rule: dict = {
                "name": rule_name,
                "severity": severities if severities else ["any"],
                "host": host if host in ("any", "client", "server") else "any",
                "cve": cves if cves else ["any"],
                "vendor_id": vendor_ids if vendor_ids else ["any"],
                "category": category,
                "threat_name": threat_name,
            }
            rules.append(rule)
        if not rules:
            rules = [dict(_DEFAULT_VULN_RULE)]
        d: dict = {"name": name, "rules": rules}
        if desc:
            d["description"] = desc
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


# URL-filtering flags with a direct SCM field (pan-scm-sdk UrlAccessProfileCreateModel).
_URL_YES_FLAGS = {
    "cloud-inline-cat", "local-inline-cat", "log-container-page-only",
    "log-http-hdr-referer", "log-http-hdr-user-agent", "log-http-hdr-xff",
    "safe-search-enforcement",
}
_URL_CATEGORY_ACTIONS = ("alert", "allow", "block", "continue")


def _parse_credential_enforcement(ce: Element) -> tuple[dict, list[str]]:
    """credential-enforcement block -> SDK CredentialEnforcement shape.

    mode is a one-of: disabled/domain-credentials are empty containers,
    group-mapping carries the mapping name, ip-user is a free-form dict in
    the SDK so its children are preserved verbatim (snake_cased).
    """
    out: dict = {}
    unsupported: list[str] = []
    mode_el = ce.find("mode")
    if mode_el is not None:
        for child in mode_el:
            tag = child.tag.replace("-", "_")
            if child.tag == "group-mapping":
                out["mode"] = {"group_mapping": child.text or ""}
            elif len(child):
                out["mode"] = {tag: _xml_to_dict(child)}
            else:
                out["mode"] = {tag: {}}
            break
    for action in _URL_CATEGORY_ACTIONS:
        members = get_members(ce, f"{action}/member")
        if members:
            out[action] = members
    # SCM CredentialEnforcement has no redirect list.
    if get_members(ce, "redirect/member"):
        unsupported.append("credential-enforcement/redirect")
    severity = ce.findtext("log-severity")
    if severity:
        out["log_severity"] = severity
    return out, unsupported


def export_url_access_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export URL-filtering profiles with full content (issue #67).

    Shape mirrors pan-scm-sdk UrlAccessProfileCreateModel: category action
    lists, credential enforcement, safe-search/logging flags and inline
    category exceptions. enable-container-page, http-header-insertion,
    override and disable-override have no SCM representation and become
    migration notes.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/url-filtering"):
        d: dict = {"name": entry.get("name", "")}
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        for action in (*_URL_CATEGORY_ACTIONS, "redirect"):
            members = get_members(entry, f"{action}/member")
            if members:
                d[action] = members
        flags, unsupported = _parse_flag_block(
            entry, _URL_YES_FLAGS,
            # Exported explicitly below/above — not unsupported content.
            ignore={"description", "credential-enforcement", "mlav-category-exception",
                    *_URL_CATEGORY_ACTIONS, "redirect"},
        )
        d.update(flags)
        exceptions = get_members(entry, "mlav-category-exception/member")
        if exceptions:
            d["mlav_category_exception"] = exceptions
        ce = entry.find("credential-enforcement")
        if ce is not None:
            ce_out, ce_unsup = _parse_credential_enforcement(ce)
            if ce_out:
                d["credential_enforcement"] = ce_out
            unsupported.extend(ce_unsup)
        unsupported.extend(_unsupported_tags(
            entry, ("enable-container-page", "http-header-insertion", "override")))
        _note_unsupported(d, unsupported)
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


# SSL proxy flag sets accepted by the pan-scm-sdk decryption CreateModels
# (PAN-OS tag names; exported keys are their snake_case forms). PAN-OS has
# extra block-if-* toggles (HSM/SNI/resource checks) that SCM cannot
# represent — those become migration notes.
_SSL_FORWARD_PROXY_FLAGS = {
    "auto-include-altname", "block-client-cert", "block-expired-certificate",
    "block-timeout-cert", "block-tls13-downgrade-no-resource",
    "block-unknown-cert", "block-unsupported-cipher", "block-unsupported-version",
    "block-untrusted-issuer", "restrict-cert-exts", "strip-alpn",
}
_SSL_INBOUND_PROXY_FLAGS = {
    "block-if-hsm-unavailable", "block-if-no-resource",
    "block-unsupported-cipher", "block-unsupported-version",
}
_SSL_NO_PROXY_FLAGS = {"block-expired-certificate", "block-untrusted-issuer"}
# All 14 PAN-OS ssl-protocol-settings toggles have SCM fields. The SDK
# defaults them to True, so explicit 'no' must be exported as False.
_SSL_PROTOCOL_FLAGS = {
    "auth-algo-md5", "auth-algo-sha1", "auth-algo-sha256", "auth-algo-sha384",
    "enc-algo-3des", "enc-algo-aes-128-cbc", "enc-algo-aes-128-gcm",
    "enc-algo-aes-256-cbc", "enc-algo-aes-256-gcm", "enc-algo-chacha20-poly1305",
    "enc-algo-rc4", "keyxchg-algo-dhe", "keyxchg-algo-ecdhe", "keyxchg-algo-rsa",
}


def export_decryption_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export decryption profiles with full SSL/SSH content (issue #67).

    Shape mirrors pan-scm-sdk DecryptionProfileCreateModel: ssl-forward-proxy,
    ssl-inbound-proxy, ssl-no-proxy and ssl-protocol-settings. The SDK has no
    ssh_proxy field — PAN-OS ssh-proxy settings are exported informationally
    and flagged with a migration note so nothing is dropped silently.
    description is kept for fidelity even though SCM cannot store it.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/decryption"):
        d: dict = {"name": entry.get("name", "")}
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        unsupported: list[str] = []
        for tag, dst, allowed in (
            ("ssl-forward-proxy", "ssl_forward_proxy", _SSL_FORWARD_PROXY_FLAGS),
            ("ssl-inbound-proxy", "ssl_inbound_proxy", _SSL_INBOUND_PROXY_FLAGS),
            ("ssl-no-proxy", "ssl_no_proxy", _SSL_NO_PROXY_FLAGS),
        ):
            el = entry.find(tag)
            if el is not None:
                flags, unsup = _parse_flag_block(el, allowed)
                if flags:
                    d[dst] = flags
                unsupported.extend(f"{tag}/{u}" for u in unsup)
        sps = entry.find("ssl-protocol-settings")
        if sps is not None:
            settings: dict = {}
            for src, dst in (("min-version", "min_version"), ("max-version", "max_version")):
                val = sps.findtext(src)
                if val:
                    settings[dst] = val
            flags, unsup = _parse_flag_block(sps, _SSL_PROTOCOL_FLAGS, keep_no=True)
            settings.update(flags)
            unsupported.extend(f"ssl-protocol-settings/{u}" for u in unsup)
            if settings:
                d["ssl_protocol_settings"] = settings
        ssh = entry.find("ssh-proxy")
        if ssh is not None:
            # Informational only — the SDK has no ssh_proxy field.
            ssh_out = {child.tag.replace("-", "_"): child.text == "yes"
                       for child in ssh if child.text in ("yes", "no")}
            if ssh_out:
                d["ssh_proxy"] = ssh_out
                unsupported.append("ssh-proxy")
        unsupported.extend(_unsupported_tags(entry, ("forwarded-only", "disable-override")))
        if entry.findtext("interface"):
            unsupported.append("interface")
        _note_unsupported(d, unsupported)
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_dns_security_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export DNS-security profiles with full botnet-domains content (issue #67).

    Shape mirrors pan-scm-sdk DnsSecurityProfileCreateModel: category verdicts,
    custom lists, sinkhole and whitelist. Legacy botnet-domains
    threat-exception / rtype-action have no SCM representation and become
    migration notes.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/dns-security"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        unsupported: list[str] = []
        botnet = entry.find("botnet-domains")
        if botnet is not None:
            bd: dict = {}
            cats = []
            for c in botnet.findall("dns-security-categories/entry"):
                # SCM requires action per category; PAN-OS default is 'default'.
                cat: dict = {
                    "name": c.get("name", ""),
                    "action": c.findtext("action") or "default",
                }
                for src, dst in (("log-level", "log_level"),
                                 ("packet-capture", "packet_capture")):
                    val = c.findtext(src)
                    if val:
                        cat[dst] = val
                cats.append(cat)
            if cats:
                bd["dns_security_categories"] = cats
            lists = []
            for l in botnet.findall("lists/entry"):
                item: dict = {"name": l.get("name", "")}
                action, unknown_action = _parse_profile_action(
                    l.find("action"),
                    _DNS_SECURITY_LIST_ACTIONS,
                    object_path=f"security_profiles/dns_security/{name}",
                    field_prefix=f"botnet-domains/lists/{item['name']}/action",
                )
                if action:
                    item["action"] = action
                elif unknown_action is not None:
                    unsupported.append(
                        f"botnet-domains/lists/{item['name']}/action ({unknown_action})"
                    )
                else:
                    # SCM requires an action per list entry; don't fabricate one.
                    unsupported.append(f"botnet-domains/lists/{item['name']}/action (missing)")
                pc = l.findtext("packet-capture")
                if pc:
                    item["packet_capture"] = pc
                lists.append(item)
            if lists:
                bd["lists"] = lists
            sh = botnet.find("sinkhole")
            if sh is not None:
                # SCM requires both addresses; PAN-OS defaults per codegen spec.
                ipv4 = sh.findtext("ipv4-address") or "pan-sinkhole-default-ip"
                ipv6 = sh.findtext("ipv6-address") or "::1"
                bd["sinkhole"] = {"ipv4_address": ipv4, "ipv6_address": ipv6}
                # SCM only accepts the default sinkhole values — a custom IP
                # would fail CreateModel validation, so flag it explicitly.
                if ipv4 not in ("pan-sinkhole-default-ip", "127.0.0.1"):
                    unsupported.append(f"botnet-domains/sinkhole/ipv4-address ({ipv4})")
                if ipv6 != "::1":
                    unsupported.append(f"botnet-domains/sinkhole/ipv6-address ({ipv6})")
            wl = []
            for w in botnet.findall("whitelist/entry"):
                item = {"name": w.get("name", "")}
                wdesc = w.findtext("description")
                if wdesc:
                    item["description"] = wdesc
                wl.append(item)
            if wl:
                bd["whitelist"] = wl
            if bd:
                d["botnet_domains"] = bd
            for tag in ("threat-exception", "rtype-action"):
                el = botnet.find(tag)
                if el is not None and len(el):
                    unsupported.append(f"botnet-domains/{tag}")
        unsupported.extend(_unsupported_tags(entry, ("disable-override",)))
        _note_unsupported(d, unsupported)
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_file_blocking_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export file blocking profiles including rules (rules are simple enough to extract).

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/file-blocking"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        rules = []
        for rule_el in entry.findall("rules/entry"):
            rule: dict = {"name": rule_el.get("name", "")}
            apps = get_members(rule_el, "application/member")
            ftypes = get_members(rule_el, "file-type/member")
            direction = rule_el.findtext("direction") or "both"
            action = rule_el.findtext("action") or "alert"
            if apps:
                rule["application"] = apps
            if ftypes:
                rule["file_type"] = ftypes
            rule["direction"] = direction
            rule["action"] = action
            rules.append(rule)
        d: dict = {"name": name}
        if desc:
            d["description"] = desc
        if rules:
            d["rules"] = rules
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


# Zone-protection yes/no flags -> SDK field names. These are NOT a mechanical
# dash->snake of the PAN-OS tags (pan-scm-sdk ZoneProtectionProfileCreateModel).
_ZONE_DISCARD_FLAGS = {
    "discard-ip-spoof": "spoofed_ip_discard",
    "discard-ip-frag": "fragmented_traffic_discard",
    "discard-strict-source-routing": "strict_source_routing_discard",
    "discard-loose-source-routing": "loose_source_routing_discard",
    "discard-timestamp": "timestamp_discard",
    "discard-record-route": "record_route_discard",
    "discard-security": "security_discard",
    "discard-stream-id": "stream_id_discard",
    "discard-unknown-option": "unknown_option_discard",
    "discard-malformed-option": "malformed_option_discard",
    "discard-overlapping-tcp-segment-mismatch": "mismatched_overlapping_tcp_segment_discard",
    "discard-tcp-split-handshake": "tcp_handshake_discard",
    "discard-tcp-syn-with-data": "tcp_syn_with_data_discard",
    "discard-tcp-synack-with-data": "tcp_synack_with_data_discard",
    "discard-icmp-ping-zero-id": "icmp_ping_zero_id_discard",
    "discard-icmp-frag": "icmp_frag_discard",
    "discard-icmp-large-packet": "icmp_large_packet_discard",
    "discard-icmp-error": "discard_icmp_embedded_error",
    "remove-tcp-timestamp": "tcp_timestamp_strip",
    "strip-tcp-fast-open-and-data": "tcp_fast_open_and_data_strip",
    "suppress-icmp-timeexceeded": "suppress_icmp_timeexceeded",
    "suppress-icmp-needfrag": "suppress_icmp_needfrag",
    "strict-ip-check": "strict_ip_check",
}
# Enum-valued zone-protection settings the SDK accepts verbatim.
_ZONE_ENUM_FLAGS = {
    "tcp-reject-non-syn": ("reject_non_syn_tcp", {"global", "yes", "no"}),
    "asymmetric-path": ("asymmetric_path", {"global", "drop", "bypass"}),
    "strip-mptcp-option": ("mptcp_option_strip", {"global", "yes", "no"}),
}
_ZONE_FLOOD_PROTOS = ("tcp-syn", "udp", "icmp", "icmpv6", "other-ip", "sctp-init")


def export_zone_protection_profiles(network_root) -> list[dict]:
    """Export zone protection profiles with full content (issue #67).

    Source path is network/profiles/zone-protection-profile (the PAN-OS tag
    per pan-os-codegen; the previous 'zone-protection' path matched nothing).
    Shape mirrors pan-scm-sdk ZoneProtectionProfileCreateModel: flood rates,
    scan/scan-white-list, discard/strip/suppress flags, ipv6 (free-form dict
    in the SDK), non-ip-protocol and L2 SGT protection. net-inspection has no
    SCM representation and becomes a migration note.
    """
    out = []
    if network_root is None:
        return out
    container = network_root.find("profiles/zone-protection-profile")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        unsupported: list[str] = []

        flood_el = entry.find("flood")
        if flood_el is not None:
            flood: dict = {}
            for proto in _ZONE_FLOOD_PROTOS:
                proto_el = flood_el.find(proto)
                if proto_el is None:
                    continue
                parsed = _snake_keys(
                    _parse_flood_proto(
                        proto_el,
                        object_path=f"security_profiles/zone_protection/{name}",
                        proto_name=proto,
                    )
                )
                # Zone-protection RED has no block duration (that is DoS-only);
                # the SDK FloodRed model forbids extra keys.
                parsed.get("red", {}).pop("block", None)
                flood[proto.replace("-", "_")] = parsed
            # PAN-OS models red/syn-cookies as mutually exclusive variants
            # (codegen variant_group_id) and the SDK enforces it. If a config
            # carries both, keep syn-cookies and flag the dropped RED rates.
            tcp_syn = flood.get("tcp_syn", {})
            if "red" in tcp_syn and "syn_cookies" in tcp_syn:
                tcp_syn.pop("red")
                unsupported.append("flood/tcp-syn/red (SCM allows only one of red/syn-cookies)")
            if flood:
                d["flood"] = flood

        scans = []
        for s in entry.findall("scan/entry"):
            scan: dict = {"name": s.get("name", "")}
            action, unknown_action = _parse_profile_action(
                s.find("action"),
                _ZONE_PROTECTION_SCAN_ACTIONS,
                object_path=f"security_profiles/zone_protection/{name}",
                field_prefix=f"scan/{scan['name']}/action",
            )
            if action:
                scan["action"] = action
            elif unknown_action is not None:
                unsupported.append(f"scan/{scan['name']}/action ({unknown_action})")
            for key in ("interval", "threshold"):
                val = _parse_int(
                    s.findtext(key),
                    object_path=f"security_profiles/zone_protection/{name}",
                    field=f"scan/{scan['name']}/{key}",
                )
                if val is not None:
                    scan[key] = val
            scans.append(scan)
        if scans:
            d["scan"] = scans
        whitelist = []
        for w in entry.findall("scan-white-list/entry"):
            item: dict = {"name": w.get("name", "")}
            for key in ("ipv4", "ipv6"):
                val = w.findtext(key)
                if val:
                    item[key] = val
            whitelist.append(item)
        if whitelist:
            d["scan_white_list"] = whitelist

        for tag, field in _ZONE_DISCARD_FLAGS.items():
            if entry.findtext(tag) == "yes":
                d[field] = True
        for tag, (field, values) in _ZONE_ENUM_FLAGS.items():
            val = entry.findtext(tag)
            if val in values:
                d[field] = val
            elif val is not None:
                unsupported.append(f"{tag} ({val})")

        ipv6_el = entry.find("ipv6")
        if ipv6_el is not None and len(ipv6_el):
            # SDK models ipv6 as Dict[str, Any] — preserve the whole block.
            d["ipv6"] = _xml_to_dict(ipv6_el)

        nip = entry.find("non-ip-protocol")
        if nip is not None:
            nip_out: dict = {}
            list_type = nip.findtext("list-type")
            if list_type:
                nip_out["list_type"] = list_type
            protocols = []
            for p in nip.findall("protocol/entry"):
                name = p.get("name", "")
                proto_entry: dict = {
                    "name": name,
                    "ether_type": p.findtext("ether-type") or name,
                }
                enable = p.findtext("enable")
                if enable is not None:
                    proto_entry["enable"] = enable == "yes"
                protocols.append(proto_entry)
            if protocols:
                nip_out["protocol"] = protocols
            if nip_out:
                d["non_ip_protocol"] = nip_out

        l2 = entry.find("l2-sec-group-tag-protection")
        if l2 is not None:
            tags = []
            for t in l2.findall("tags/entry"):
                name = t.get("name", "")
                tag_out: dict = {"name": name, "tag": t.findtext("tag") or name}
                enable = t.findtext("enable")
                if enable is not None:
                    tag_out["enable"] = enable == "yes"
                tags.append(tag_out)
            if tags:
                d["l2_sec_group_tag_protection"] = {"tags": tags}

        unsupported.extend(_unsupported_tags(entry, ("net-inspection", "disable-override")))
        _note_unsupported(d, unsupported)
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_lldp_profiles(network_root) -> list[dict]:
    """Export LLDP profiles from network/profiles/lldp-profile."""
    out = []
    if network_root is None:
        return out
    container = network_root.find("profiles/lldp-profile")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        mode = entry.findtext("mode")
        if mode:
            d["mode"] = mode
        snmp = entry.findtext("snmp-syslog-notification")
        if snmp is not None:
            d["snmp_syslog_notification"] = snmp.lower() == "yes"
        tlvs_el = entry.find("option-tlvs")
        if tlvs_el is not None:
            tlvs: dict = {}
            for scm_key, xml_tag in (
                ("port_description", "port-description"),
                ("system_name", "system-name"),
                ("system_description", "system-description"),
                ("system_capabilities", "system-capabilities"),
            ):
                val = tlvs_el.findtext(xml_tag)
                if val is not None:
                    tlvs[scm_key] = val.lower() == "yes"
            mgmt_el = tlvs_el.find("management-address")
            if mgmt_el is not None:
                mgmt: dict = {}
                enabled_text = mgmt_el.findtext("enabled")
                if enabled_text is not None:
                    mgmt["enabled"] = enabled_text.lower() == "yes"
                iplist_el = mgmt_el.find("iplist")
                if iplist_el is not None:
                    mgmt["iplist"] = [
                        {k: e.findtext(k) or "" for k in ("name", "interface", "ipv4", "ipv6")}
                        for e in iplist_el.findall("entry")
                    ]
                if mgmt:
                    tlvs["management_address"] = mgmt
            if tlvs:
                d["option_tlvs"] = tlvs
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_virtual_wires(network_root) -> list[dict]:
    """Export virtual wire pairings from network/virtual-wire."""
    out = []
    if network_root is None:
        return out
    container = network_root.find("virtual-wire")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        iface1 = entry.findtext("interface1")
        if iface1:
            d["interface1"] = iface1
        iface2 = entry.findtext("interface2")
        if iface2:
            d["interface2"] = iface2
        tag_allowed = entry.findtext("tag-allowed")
        if tag_allowed:
            d["tag_allowed"] = tag_allowed
        multi_vlan = entry.findtext("multi-vlan")
        if multi_vlan is not None:
            d["multi_vlan"] = multi_vlan.lower() == "yes"
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_dhcp_servers(network_root) -> list[dict]:
    """Export DHCP server configuration from network/dhcp/interface.

    Covers an interface acting as a DHCP *server* (leases, IP pool,
    reservations, DNS/gateway options). Separate from DHCP *client*
    configuration on layer3 interfaces (network/interface/.../dhcp-client).
    """
    out = []
    if network_root is None:
        return out
    container = network_root.find("dhcp/interface")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        if not name:
            continue
        server = entry.find("server")
        if server is None:
            continue

        d: dict = {"interface": name}

        mode = server.findtext("mode")
        if mode:
            d["mode"] = mode

        probe_ip = server.findtext("probe-ip")
        if probe_ip is not None:
            d["probe_ip"] = probe_ip.lower() == "yes"

        option = server.find("option")
        if option is not None:
            gateway = option.findtext("gateway")
            if gateway:
                d["gateway"] = gateway
            subnet_mask = option.findtext("subnet-mask")
            if subnet_mask:
                d["subnet_mask"] = subnet_mask
            dns_primary = option.findtext("dns/primary")
            if dns_primary:
                d["dns_primary"] = dns_primary
            dns_secondary = option.findtext("dns/secondary")
            if dns_secondary:
                d["dns_secondary"] = dns_secondary
            lease_timeout = _parse_int(
                option.findtext("lease/timeout"),
                object_path=f"network/dhcp_servers/{name}",
                field="option/lease/timeout",
            )
            if lease_timeout is not None:
                d["lease_timeout"] = lease_timeout

        ip_pool = [m.text for m in server.findall("ip-pool/member") if m.text]
        if ip_pool:
            d["ip_pool"] = ip_pool

        reserved = []
        for r in server.findall("reserved/entry"):
            ip = r.get("name", "")
            if not ip:
                continue
            reserved.append({"ip": ip, "mac": r.findtext("mac") or ""})
        if reserved:
            d["reserved"] = reserved

        out.append(d)
    out.sort(key=lambda x: x["interface"].lower())
    return out


def _parse_flood_proto(
    el: Element,
    *,
    object_path: str | None = None,
    proto_name: str | None = None,
) -> dict:
    """Parse a single flood protocol element (tcp-syn, udp, icmp, icmpv6, other-ip)."""
    out: dict = {}
    enable_text = el.findtext("enable")
    if enable_text is not None:
        out["enable"] = enable_text.lower() == "yes"
    prefix = f"flood/{proto_name}" if proto_name else "flood"
    for section in ("red", "syn-cookies"):
        sec_el = el.find(section)
        if sec_el is None:
            continue
        sec: dict = {}
        for rate_key in ("alarm-rate", "activate-rate", "maximal-rate"):
            parsed = _parse_int(
                sec_el.findtext(rate_key),
                object_path=object_path,
                field=f"{prefix}/{section}/{rate_key}",
            )
            if parsed is not None:
                sec[rate_key] = parsed
        block_el = sec_el.find("block")
        if block_el is not None:
            dur = _parse_int(
                block_el.findtext("duration"),
                object_path=object_path,
                field=f"{prefix}/{section}/block/duration",
            )
            if dur is not None:
                sec["block"] = {"duration": dur}
        if sec:
            out[section] = sec
    return out


def export_dos_protection_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export DoS protection profiles with full flood and resource settings.

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged exporters.
    DoS *rules* stay vsys-only — they are rulebase entries, not shared objects.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "profiles/dos-protection"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        desc = entry.findtext("description")
        if desc:
            d["description"] = desc

        # type: aggregate or classified — SCM requires this field; PAN-OS defaults to aggregate
        type_el = entry.find("type")
        if type_el is not None and type_el.find("classified") is not None:
            d["type"] = "classified"
        else:
            d["type"] = "aggregate"

        # flood protection settings
        flood_el = entry.find("flood")
        if flood_el is not None:
            flood: dict = {}
            for proto in ("tcp-syn", "udp", "icmp", "icmpv6", "other-ip"):
                proto_el = flood_el.find(proto)
                if proto_el is not None:
                    parsed = _parse_flood_proto(
                        proto_el,
                        object_path=f"security_profiles/dos_protection/{name}",
                        proto_name=proto,
                    )
                    if parsed:
                        flood[proto] = parsed
            if flood:
                d["flood"] = flood

        # resource protection settings
        resource_el = entry.find("resource")
        if resource_el is not None:
            sessions_el = resource_el.find("sessions")
            if sessions_el is not None:
                sessions: dict = {}
                enabled_text = sessions_el.findtext("enabled")
                if enabled_text is not None:
                    sessions["enabled"] = enabled_text.lower() == "yes"
                limit = _parse_int(
                    sessions_el.findtext("max-concurrent-limit"),
                    object_path=f"security_profiles/dos_protection/{name}",
                    field="resource/sessions/max-concurrent-limit",
                )
                if limit is not None:
                    sessions["max-concurrent-limit"] = limit
                if sessions:
                    d["resource"] = {"sessions": sessions}

        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


_DOS_RULE_ACTIONS = frozenset({"deny", "allow", "protect"})


def _dos_both_modes_note(cls_el: Element) -> str:
    """Migration note for a DoS rule that defines both protection modes.

    Names everything the dropped <classified> block carried — profile,
    classification criteria, and rate thresholds — so an operator can
    recreate it manually in SCM.
    """
    parts: list[str] = []
    profile = cls_el.findtext("profile")
    if profile:
        parts.append(f"profile '{profile}'")
    criteria = cls_el.find("classification-criteria")
    if criteria is not None:
        for child in criteria:
            text = (child.text or "").strip()
            if text:
                parts.append(f"classification-criteria {child.tag} '{text}'")
            else:
                parts.append(f"classification-criteria {child.tag}")
    for rate_key in ("alarm-rate", "activate-rate", "maximal-rate"):
        val = cls_el.findtext(rate_key)
        if val is not None:
            parts.append(f"{rate_key} {val}")
    head = (
        "SCM DoS rules carry one protection mode (aggregate OR "
        "classified, oneOf); this rule defines both. Keeping "
        "'aggregate'; "
    )
    tail = ". Recreate the classified settings manually in SCM."
    if parts:
        return head + "dropped 'classified': " + ", ".join(parts) + tail
    return head + "dropped 'classified'." + tail


def export_dos_protection_rules(vsys_root, *, rulebase: str | None = None) -> list[dict]:
    """Export DoS protection rules from a vsys rulebase or Panorama pre/post-rulebase."""
    out = []
    container = _find_rules_container(
        vsys_root, "dos", rulebase, legacy_fallback=True
    )
    if container is None:
        return out
    for rule in container.findall("entry"):
        name = rule.get("name", "")
        d: dict = {"name": name}

        disabled_text = rule.findtext("disabled")
        d["disabled"] = disabled_text is not None and disabled_text.lower() == "yes"

        # Zones: from/zone/member and to/zone/member
        from_zones = get_members(rule, "from/zone/member")
        d["from"] = from_zones if from_zones else ["any"]
        to_zones = get_members(rule, "to/zone/member")
        d["to"] = to_zones if to_zones else ["any"]

        src = get_members(rule, "source/member")
        d["source"] = src if src else ["any"]
        dst = get_members(rule, "destination/member")
        d["destination"] = dst if dst else ["any"]
        src_user = get_members(rule, "source-user/member")
        d["source_user"] = src_user if src_user else ["any"]
        svc = get_members(rule, "service/member")
        d["service"] = svc if svc else ["any"]

        # action: deny / allow / protect
        unsupported: list[str] = []
        action_el = rule.find("action")
        if action_el is not None:
            action_tag = next((c.tag for c in action_el), None)
            if action_tag is not None:
                if action_tag in _DOS_RULE_ACTIONS:
                    d["action"] = {action_tag: {}}
                else:
                    unsupported.append(f"action ({action_tag})")
        else:
            d["action"] = {"deny": {}}

        # protection: SCM's DoS rule API models protection as oneOf
        # aggregate | classified (pan-scm-sdk 0.14.0), so a rule defining
        # both PAN-OS modes can only carry one. Precedence: aggregate
        # (pre-existing behavior); the dropped classified content is
        # recorded as a migration note instead of vanishing silently.
        prot_el = rule.find("protection")
        if prot_el is not None:
            agg_el = prot_el.find("aggregate")
            cls_el = prot_el.find("classified")
            if agg_el is not None:
                profile_name = agg_el.findtext("profile") or ""
                prot: dict = {"aggregate": {}}
                if profile_name:
                    prot["aggregate"]["profile"] = profile_name
                d["protection"] = prot
                if cls_el is not None:
                    d.setdefault("_migration_notes", []).append(
                        _dos_both_modes_note(cls_el)
                    )
            elif cls_el is not None:
                profile_name = cls_el.findtext("profile") or ""
                prot = {"classified": {}}
                if profile_name:
                    prot["classified"]["profile"] = profile_name
                for rate_key in ("alarm-rate", "activate-rate", "maximal-rate"):
                    val = _parse_int(
                        cls_el.findtext(rate_key),
                        object_path=f"policy/dos_protection_rules/{name}",
                        field=f"protection/classified/{rate_key}",
                    )
                    if val is not None:
                        prot["classified"][rate_key] = val
                d["protection"] = prot

        log_setting = rule.findtext("log-setting")
        if log_setting:
            d["log_setting"] = log_setting
        schedule = rule.findtext("schedule")
        if schedule:
            d["schedule"] = schedule
        tags = get_members(rule, "tag/member")
        if tags:
            d["tag"] = tags
        if rulebase is not None:
            d["rulebase"] = rulebase

        _note_unsupported(d, unsupported)
        out.append(d)
    return out


# ── Chunk 3: Applications, Schedules, EDLs, Server Profiles, Auth Profiles ───

# Shared PAN-OS <characteristic><member> tokens -> SCM boolean fields common
# to both ApplicationCreateModel and ApplicationFiltersCreateModel
# (pan-scm-sdk==0.14.0), including PAN-OS / App-ID vocabulary aliases.
_COMMON_APPLICATION_CHARACTERISTIC_MAP: dict[str, str] = {
    # Canonical PAN-OS / SCM kebab-case names
    "evasive": "evasive",
    "pervasive": "pervasive",
    "excessive-bandwidth-use": "excessive_bandwidth_use",
    "used-by-malware": "used_by_malware",
    "transfers-files": "transfers_files",
    "has-known-vulnerabilities": "has_known_vulnerabilities",
    "tunnels-other-apps": "tunnels_other_apps",
    "prone-to-misuse": "prone_to_misuse",
    # PAN-OS alternate / App-ID characteristic vocabulary aliases
    "evades": "evasive",
    "evasive-behavior": "evasive",
    "pervasive-use": "pervasive",
    "excessive-bandwidth": "excessive_bandwidth_use",
    "consume-big-bandwidth": "excessive_bandwidth_use",
    "able-to-transfer-file": "transfers_files",
    "has-known-vulnerability": "has_known_vulnerabilities",
    "tunnel-other-application": "tunnels_other_apps",
    "tunnels-other-applications": "tunnels_other_apps",
}

# Explicit PAN-OS <application>/<characteristic>/<member> -> SCM
# ApplicationCreateModel (pan-scm-sdk==0.14.0) boolean field mapping.
APPLICATION_CHARACTERISTIC_FIELDS: dict[str, str] = {
    **_COMMON_APPLICATION_CHARACTERISTIC_MAP,
    "no-certifications": "no_certifications",
}


def _extract_application_characteristics(
    entry: Element,
) -> tuple[dict[str, bool], list[str]]:
    """Map <characteristic><member> tokens to SCM boolean fields.

    Returns ``(bool_fields, unknown_tokens)``. Recognized tokens emit ``True``
    only (absent tokens produce no ``False`` keys); distinct unrecognized
    non-empty tokens are returned in XML order for migration warnings.
    """
    fields: dict[str, bool] = {}
    unknown: list[str] = []
    seen_unknown: set[str] = set()
    for raw in get_members(entry, "characteristic/member"):
        token = raw.strip()
        if not token:
            continue
        scm_field = APPLICATION_CHARACTERISTIC_FIELDS.get(token.lower())
        if scm_field is not None:
            fields[scm_field] = True
        elif token not in seen_unknown:
            seen_unknown.add(token)
            unknown.append(token)
    return fields, unknown


def export_custom_applications(
    vsys_root,
    shared_root=None,
    warnings: list[dict] | None = None,
) -> list[dict]:
    """Export custom application definitions from vsys + shared scopes.

    Merges via iter_entries (vsys first, then shared), matching the viewer
    (get_applications) and the #107 shared-merge convention: an entry present
    in both scopes appears twice, one per scope — no dedupe.

    Default ports (<default><port><member>) are exported as ``ports`` — member
    text verbatim, in XML order — matching the viewer's Default Port(s) column
    and SCM ApplicationCreateModel.ports. default/ident-by-ip-protocol has no
    matching field in pan-scm-sdk 0.14.0 and is intentionally not exported.

    Recognized <characteristic><member> tokens are mapped via
    APPLICATION_CHARACTERISTIC_FIELDS to SCM ApplicationCreateModel booleans
    (emitted only when True). Unrecognized tokens are appended to ``warnings``
    when provided.
    """
    entries: list[tuple[dict, list[str]]] = []
    for entry, _ in iter_entries(vsys_root, shared_root, "application"):
        name = entry.get("name", "")
        risk = _parse_int(
            entry.findtext("risk"),
            object_path=f"objects/custom_applications/{name}",
            field="risk",
            default=1,
        )
        d: dict = {
            "name": name,
            "category": entry.findtext("category") or "business-systems",
            "subcategory": entry.findtext("subcategory") or "other",
            "technology": entry.findtext("technology") or "client-server",
            "risk": risk,
        }
        desc = entry.findtext("description") or ""
        if desc:
            d["description"] = desc
        ports = get_members(entry, "default/port/member")
        if ports:
            d["ports"] = ports
        char_fields, unknown_tokens = _extract_application_characteristics(entry)
        d.update(char_fields)
        entries.append((d, unknown_tokens))
    entries.sort(key=lambda item: item[0]["name"].lower())
    if warnings is not None:
        for app, unknown_tokens in entries:
            for token in unknown_tokens:
                warnings.append({
                    "severity": "warn",
                    "object_path": f"objects/custom_applications/{app['name']}",
                    "message": (
                        f"Custom application '{app['name']}' has unrecognized "
                        f"characteristic '{token}' which has no matching SCM "
                        "Application boolean field and was skipped."
                    ),
                })
    return [app for app, _ in entries]


# PAN-OS <application-filter>/<characteristic>/<member> tokens -> SCM
# ApplicationFiltersCreateModel (pan-scm-sdk==0.14.0) boolean field names.
APPLICATION_FILTER_CHARACTERISTIC_MAP: dict[str, str] = {
    **_COMMON_APPLICATION_CHARACTERISTIC_MAP,
    "is-saas": "is_saas",
}


def export_application_filters(
    vsys_root,
    shared_root=None,
    warnings: list[dict] | None = None,
) -> list[dict]:
    """Export application filter definitions from vsys + shared scopes.

    Merges via iter_entries (vsys first, then shared), matching the viewer
    (get_application_filters) and the #107 shared-merge convention: an entry
    present in both scopes appears twice, one per scope — no dedupe.

    Maps supported ``<characteristic><member>`` tokens to their corresponding
    SCM ``ApplicationFiltersCreateModel`` boolean fields (True only; absent
    characteristics are omitted). Unrecognized tokens are recorded as
    migration warnings when ``warnings`` is provided (wired to
    ``migration_warnings`` by ``build_export()``).
    """
    out = []
    pending_warnings: list[tuple[str, dict]] = []
    for entry, _ in iter_entries(vsys_root, shared_root, "application-filter"):
        name = entry.get("name", "")
        d: dict = {"name": name}
        categories = get_members(entry, "category/member")
        subcategories = get_members(entry, "subcategory/member")
        technologies = get_members(entry, "technology/member")
        risk_strs = get_members(entry, "risk/member")
        risks = []
        for r in risk_strs:
            parsed_r = _parse_int(
                r,
                object_path=f"objects/application_filters/{name}",
                field="risk",
            )
            if parsed_r is not None:
                risks.append(parsed_r)
        if categories:
            d["category"] = categories
        if subcategories:
            d["subcategory"] = subcategories
        if technologies:
            d["technology"] = technologies
        if risks:
            d["risk"] = risks
        for raw_char in get_members(entry, "characteristic/member"):
            token = raw_char.strip()
            if not token:
                continue
            scm_field = APPLICATION_FILTER_CHARACTERISTIC_MAP.get(token.lower())
            if scm_field is not None:
                d[scm_field] = True
            elif warnings is not None:
                pending_warnings.append((name.lower(), {
                    "severity": "warn",
                    "object_path": f"objects/application_filters/{name}",
                    "message": (
                        f"Application filter '{name}' has unsupported characteristic "
                        f"'{token}'; no matching SCM ApplicationFilters field exists, "
                        "so it was omitted from the export. Review this filter in SCM."
                    ),
                }))
        new_appid = entry.findtext("new-appid")
        if new_appid == "yes":
            d["new_appid"] = True
        excludes = get_members(entry, "exclude/member")
        if excludes:
            d["exclude"] = excludes
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    if warnings is not None and pending_warnings:
        pending_warnings.sort(key=lambda item: item[0])
        warnings.extend(w for _, w in pending_warnings)
    return out


def export_schedules(vsys_root, shared_root=None) -> list[dict]:
    """Export schedule objects from vsys/schedule + shared/schedule.

    Merges via iter_entries (vsys first, then shared); same-name entries in
    both scopes are kept once per scope (#107 convention, #129).

    PAN-OS weekly days use text content (e.g. <monday>09:00-17:00</monday>),
    not member elements. Multiple ranges within a day are comma-separated.
    """
    _DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "schedule"):
        name = entry.get("name", "")
        sched_type: dict = {}

        recurring_el = entry.find("schedule-type/recurring")
        non_rec_el = entry.find("schedule-type/non-recurring")

        if recurring_el is not None:
            weekly_el = recurring_el.find("weekly")
            daily_el = recurring_el.find("daily")
            if weekly_el is not None:
                weekly: dict = {}
                for day in _DAYS:
                    day_text = (weekly_el.findtext(day) or "").strip()
                    if day_text:
                        weekly[day] = [t.strip() for t in day_text.split(",") if t.strip()]
                if weekly:
                    sched_type = {"recurring": {"weekly": weekly}}
            elif daily_el is not None:
                times = get_members(daily_el, "member")
                if times:
                    sched_type = {"recurring": {"daily": times}}
        elif non_rec_el is not None:
            times = get_members(non_rec_el, "member")
            if times:
                sched_type = {"non_recurring": times}

        d: dict = {"name": name}
        if sched_type:
            d["schedule_type"] = sched_type
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_edls(vsys_root, shared_root=None) -> list[dict]:
    """Export External Dynamic List (EDL) objects from vsys + shared scopes.

    Merges via iter_entries (vsys first, then shared), matching the #107
    shared-merge convention: an entry present in both scopes appears twice,
    one per scope — no dedupe. Panorama configs keep EDLs under <shared>.

    Supports ip, domain, and url EDL types with recurring schedules.
    Exception lists are preserved. Predefined EDLs are skipped (read-only in SCM).
    """
    _EDL_TYPES = ("ip", "domain", "url")
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "external-list"):
        name = entry.get("name", "")
        type_el = entry.find("type")
        if type_el is None:
            continue
        edl_type: dict = {}
        for type_name in _EDL_TYPES:
            child = type_el.find(type_name)
            if child is None:
                continue
            type_dict: dict = {}
            url_text = child.findtext("url") or ""
            if url_text:
                type_dict["url"] = url_text
            recurring_el = child.find("recurring")
            if recurring_el is not None:
                rec: dict = {}
                if recurring_el.find("five-minute") is not None:
                    rec["five_minute"] = {}
                if recurring_el.find("hourly") is not None:
                    rec["hourly"] = {}
                daily_el = recurring_el.find("daily")
                if daily_el is not None:
                    at = daily_el.findtext("at") or ""
                    rec["daily"] = {"at": at} if at else {}
                weekly_el = recurring_el.find("weekly")
                if weekly_el is not None:
                    w: dict = {}
                    dow = weekly_el.findtext("day-of-week")
                    if dow:
                        w["day_of_week"] = dow
                    at = weekly_el.findtext("at")
                    if at:
                        w["at"] = at
                    rec["weekly"] = w
                monthly_el = recurring_el.find("monthly")
                if monthly_el is not None:
                    m: dict = {}
                    dom = monthly_el.findtext("day-of-month")
                    if dom:
                        m["day_of_month"] = dom
                    at = monthly_el.findtext("at")
                    if at:
                        m["at"] = at
                    rec["monthly"] = m
                if rec:
                    type_dict["recurring"] = rec
            exceptions = get_members(child, "exception-list/member")
            if exceptions:
                type_dict["exception_list"] = exceptions
            edl_type[type_name] = type_dict
            break
        if not edl_type:
            continue
        out.append({"name": name, "type": edl_type})
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_log_forwarding_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export log forwarding profiles from log-settings/profiles (vsys + shared).

    Merges via iter_entries (vsys first, then shared); same-name entries in
    both scopes are kept once per scope (#107 convention, #129).

    The send_syslog / send_http forwarding destinations are exported by name
    for reference but not included in the push payload — those server profile
    references must be wired up manually in SCM after migration.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "log-settings/profiles"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        d: dict = {"name": name}
        if desc:
            d["description"] = desc
        match_list = []
        for ml_entry in entry.findall("match-list/entry"):
            ml: dict = {"name": ml_entry.get("name", "")}
            log_type = ml_entry.findtext("log-type")
            if log_type:
                ml["log_type"] = log_type
            ml["filter"] = ml_entry.findtext("filter") or "All Logs"
            # Store forwarding targets as reference — not pushed (server profiles
            # may not exist yet in SCM)
            syslog_refs = get_members(ml_entry, "send-syslog/using-syslog-setting/member")
            if syslog_refs:
                ml["_syslog_refs"] = syslog_refs
            http_refs = get_members(ml_entry, "send-http/using-http-setting/member")
            if http_refs:
                ml["_http_refs"] = http_refs
            snmp_refs = get_members(ml_entry, "send-snmptrap/using-snmptrap-setting/member")
            if snmp_refs:
                ml["_snmp_refs"] = snmp_refs
            match_list.append(ml)
        if match_list:
            d["match_list"] = match_list
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_syslog_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export syslog server profiles from log-settings/syslog (vsys + shared).

    Canonical container per pan-os-python SyslogServerProfile (#122). Merges
    vsys and shared scopes (vsys entries first, issue #107); same-name entries
    in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "log-settings/syslog"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/syslog_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=514,
            )
            servers.append({
                "name": srv_name,
                "server": srv.findtext("server") or "",
                "transport": srv.findtext("transport") or "UDP",
                "port": port,
                "format": srv.findtext("format") or "BSD",
                "facility": srv.findtext("facility") or "LOG_USER",
            })
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_http_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export HTTP server profiles from log-settings/http (vsys + shared).

    Canonical container per pan-os-python HttpServerProfile (#122). Merges
    vsys and shared scopes (vsys entries first, issue #107); same-name entries
    in both scopes are both kept, like the other shared-merged exporters.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "log-settings/http"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/http_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=443,
            )
            servers.append({
                "name": srv_name,
                "address": srv.findtext("address") or "",
                "protocol": srv.findtext("protocol") or "HTTPS",
                "port": port,
                "http_method": srv.findtext("http-method") or "POST",
            })
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_snmp_trap_server_profiles(vsys_root, shared_root=None) -> tuple[list[dict], list[dict]]:
    """Export SNMP trap server profiles from log-settings/snmptrap (vsys + shared).

    Canonical container per pan-os-python SnmpServerProfile (#122). Merges
    vsys and shared scopes (vsys entries first, issue #107); same-name entries
    in both scopes are both kept, like the other shared-merged exporters.

    Splits profiles into SNMPv2c and SNMPv3 lists based on the <version> child
    tag.  Encrypted secrets (community / authpwd / privpwd) are replaced with
    MIGRATION-PLACEHOLDER-* values; callers should emit a migration_warning.

    Returns (snmp_v2c_server_profiles, snmp_v3_server_profiles).
    """
    v2c_out: list[dict] = []
    v3_out: list[dict] = []
    for entry, _ in iter_entries(vsys_root, shared_root, "log-settings/snmptrap"):
        name = entry.get("name", "")
        version_el = entry.find("version")
        if version_el is None:
            continue
        if version_el.find("v2c") is not None:
            servers = []
            for srv in version_el.findall("v2c/server/entry"):
                servers.append({
                    "name": srv.get("name", ""),
                    "manager": srv.findtext("manager") or "",
                    "community": "MIGRATION-PLACEHOLDER-COMMUNITY",
                })
            d: dict = {"name": name}
            if servers:
                d["server"] = servers
            v2c_out.append(d)
        elif version_el.find("v3") is not None:
            servers = []
            for srv in version_el.findall("v3/server/entry"):
                servers.append({
                    "name": srv.get("name", ""),
                    "manager": srv.findtext("manager") or "",
                    "user": srv.findtext("user") or "",
                    "engineid": srv.findtext("engineid") or "",
                    "authpwd": "MIGRATION-PLACEHOLDER-AUTHPWD",
                    "privpwd": "MIGRATION-PLACEHOLDER-PRIVPWD",
                })
            d = {"name": name}
            if servers:
                d["server"] = servers
            v3_out.append(d)
    v2c_out.sort(key=lambda x: x["name"].lower())
    v3_out.sort(key=lambda x: x["name"].lower())
    return v2c_out, v3_out


def export_email_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export email server profiles from log-settings/email (vsys + shared).

    Canonical container per pan-os-python EmailServerProfile (#122). Merges
    vsys and shared scopes (vsys entries first, issue #107); same-name entries
    in both scopes are both kept, like the other shared-merged exporters.

    New export surface (#122 Correction 2): the email family had no exporter
    at all while the viewer showed it. Server fields follow pan-os-python
    EmailServer (gateway/from/to/and-also-to, protocol default SMTP, port
    default 25, plus the PAN-OS 10.0+ TLS/auth fields). The SMTP auth
    password is encrypted in PAN-OS XML — replaced with
    MIGRATION-PLACEHOLDER-SECRET. pan-scm-sdk 0.14.0 has no EmailServerProfile
    model; the writer emits a no-model migration warning (ssl/snmp precedent).
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "log-settings/email"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/email_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=25,
            )
            s: dict = {
                "name": srv_name,
                "gateway": srv.findtext("gateway") or "",
                "from": srv.findtext("from") or "",
                "to": srv.findtext("to") or "",
                "protocol": srv.findtext("protocol") or "SMTP",
                "port": port,
            }
            for xml_tag, key in (
                ("display-name", "display_name"),
                ("and-also-to", "also_to"),
                ("tls-version", "tls_version"),
                ("auth", "auth"),
                ("certificate-profile", "certificate_profile"),
                ("username", "username"),
            ):
                val = srv.findtext(xml_tag)
                if val:
                    s[key] = val
            if srv.findtext("password"):
                s["password"] = "MIGRATION-PLACEHOLDER-SECRET"
            servers.append(s)
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


# pan-scm-sdk AuthenticationProfileCreateModel.multi_factor_auth is an untyped
# Dict, so the <mfa-enable> key is not enforced by the model. Pin it here so the
# push side and tests agree. Other <multi-factor-auth> children are unsupported.
AUTH_PROFILE_MFA_ENABLE_KEY = "mfa_enable"


def export_authentication_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export authentication profiles from authentication-profile (vsys + shared).

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept, like the other shared-merged
    exporters (#122).

    Exports name, description, allow_list, method type, user_domain, and
    multi_factor_auth:

    - ``user_domain`` from ``<user-domain>`` when the element has non-empty
      (stripped) text; omitted when absent/empty.
    - ``multi_factor_auth`` from ``<multi-factor-auth>``. ``<mfa-enable>yes``
      maps to ``{AUTH_PROFILE_MFA_ENABLE_KEY: True}`` (``"mfa_enable"``),
      ``no`` to ``False``; the inner key is omitted when ``mfa-enable`` is
      absent. The parent key is omitted when that would leave an empty dict.
      Unmapped ``<multi-factor-auth>`` child tags (anything other than
      ``mfa-enable``, e.g. ``factors``) are not exported; they produce a
      ``_migration_notes`` entry naming the profile and the dropped tag
      (warn-don't-drop, same convention as the other profile exporters).
      ``build_export()`` surfaces those notes in ``migration_warnings`` and
      strips ``_migration_notes`` so the dict stays valid for
      ``AuthenticationProfileCreateModel`` (extra="forbid").

    LDAP/RADIUS profiles reference server profiles that may not exist in SCM
    — push will fail gracefully for those and require manual configuration
    after migration.
    """
    _METHOD_MAP = {
        "local-database": "local_database",
        "ldap": "ldap",
        "radius": "radius",
        "saml-idp": "saml_idp",
        "tacplus": "tacplus",
        "kerberos": "kerberos",
    }
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "authentication-profile"):
        name = entry.get("name", "")
        desc = entry.findtext("description") or ""
        allow_list = get_members(entry, "allow-list/member")
        method: dict | None = None
        method_el = entry.find("method")
        if method_el is not None:
            for panos_method, scm_method in _METHOD_MAP.items():
                child = method_el.find(panos_method)
                if child is None:
                    continue
                if panos_method == "local-database":
                    method = {"local_database": {}}
                elif panos_method == "ldap":
                    m: dict = {}
                    sp = child.findtext("server-profile")
                    if sp:
                        m["server_profile"] = sp
                    la = child.findtext("login-attribute")
                    if la:
                        m["login_attribute"] = la
                    method = {"ldap": m}
                elif panos_method == "radius":
                    m = {}
                    sp = child.findtext("server-profile")
                    if sp:
                        m["server_profile"] = sp
                    method = {"radius": m}
                else:
                    method = {scm_method: {}}
                break
        d: dict = {"name": name}
        if desc:
            d["description"] = desc
        if allow_list:
            d["allow_list"] = allow_list
        if method:
            d["method"] = method
        user_domain = (entry.findtext("user-domain") or "").strip()
        if user_domain:
            d["user_domain"] = user_domain
        mfa_el = entry.find("multi-factor-auth")
        if mfa_el is not None:
            mfa: dict = {}
            unsupported: list[str] = []
            for child in mfa_el:
                if child.tag == "mfa-enable":
                    val = (child.text or "").strip().lower()
                    if val == "yes":
                        mfa[AUTH_PROFILE_MFA_ENABLE_KEY] = True
                    elif val == "no":
                        mfa[AUTH_PROFILE_MFA_ENABLE_KEY] = False
                else:
                    unsupported.append(child.tag)
            if mfa:
                d["multi_factor_auth"] = mfa
            if unsupported:
                d.setdefault("_migration_notes", []).append(
                    f"authentication profile '{name}' dropped unsupported "
                    f"multi-factor-auth child tag(s): {', '.join(unsupported)} — "
                    "no SCM field maps these; recreate manually"
                )
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_radius_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export RADIUS server profiles from server-profile/radius (vsys + shared).

    Canonical container per real PAN-OS export structure (#122) — the same
    placement the viewers and sample use; pan-os-python 1.13.1 has no RADIUS
    model to cite. Merges vsys and shared scopes (vsys entries first, issue
    #107); same-name entries in both scopes are both kept, like the other
    shared-merged exporters.

    Secrets are encrypted in PAN-OS XML — replaced with MIGRATION-PLACEHOLDER-SECRET.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "server-profile/radius"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/radius_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=1812,
            )
            servers.append({
                "name": srv_name,
                "ip_address": srv.findtext("ip-address") or "",
                "port": port,
                "secret": "MIGRATION-PLACEHOLDER-SECRET",
            })
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        proto_el = entry.find("protocol")
        if proto_el is not None:
            for child in proto_el:
                tag = child.tag
                if tag == "CHAP":
                    d["protocol"] = {"CHAP": {}}
                elif tag == "PAP":
                    d["protocol"] = {"PAP": {}}
                elif tag == "PEAP-MSCHAPv2":
                    d["protocol"] = {"PEAP_MSCHAPv2": {}}
                elif tag == "PEAP-with-GTC":
                    d["protocol"] = {"PEAP_with_GTC": {}}
                elif tag == "EAP-TTLS-with-PAP":
                    d["protocol"] = {"EAP_TTLS_with_PAP": {}}
                break
        retries = _parse_int(
            entry.findtext("retries"),
            object_path=f"objects/radius_server_profiles/{name}",
            field="retries",
        )
        if retries is not None:
            d["retries"] = retries
        timeout = _parse_int(
            entry.findtext("timeout"),
            object_path=f"objects/radius_server_profiles/{name}",
            field="timeout",
        )
        if timeout is not None:
            d["timeout"] = timeout
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_ldap_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export LDAP server profiles from server-profile/ldap (vsys + shared).

    Canonical container per pan-os-python LdapServerProfile (#122). Merges
    vsys and shared scopes (vsys entries first, issue #107); same-name entries
    in both scopes are both kept, like the other shared-merged exporters.

    bind-password is encrypted in PAN-OS XML — replaced with MIGRATION-PLACEHOLDER-SECRET.
    """
    _LDAP_TYPE_MAP = {
        "active-directory": "active-directory",
        "e-directory": "e-directory",
        "sun": "sun",
        "other": "other",
    }
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "server-profile/ldap"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/ldap_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=389,
            )
            servers.append({
                "name": srv_name,
                "address": srv.findtext("address") or "",
                "port": port,
            })
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        base = entry.findtext("base")
        if base:
            d["base"] = base
        bind_dn = entry.findtext("bind-dn")
        if bind_dn:
            d["bind_dn"] = bind_dn
        bind_password = entry.findtext("bind-password")
        if bind_password:
            d["bind_password"] = "MIGRATION-PLACEHOLDER-SECRET"
        bind_timelimit = entry.findtext("bind-timelimit")
        if bind_timelimit:
            d["bind_timelimit"] = bind_timelimit
        ldap_type = entry.findtext("ldap-type") or entry.findtext("type")
        if ldap_type and ldap_type in _LDAP_TYPE_MAP:
            d["ldap_type"] = _LDAP_TYPE_MAP[ldap_type]
        timelimit = _parse_int(
            entry.findtext("timelimit"),
            object_path=f"objects/ldap_server_profiles/{name}",
            field="timelimit",
        )
        if timelimit is not None:
            d["timelimit"] = timelimit
        retry_interval = _parse_int(
            entry.findtext("retry-interval"),
            object_path=f"objects/ldap_server_profiles/{name}",
            field="retry-interval",
        )
        if retry_interval is not None:
            d["retry_interval"] = retry_interval
        ssl_raw = entry.findtext("ssl")
        if ssl_raw is not None:
            d["ssl"] = ssl_raw.lower() == "yes"
        verify_raw = entry.findtext("verify-server-certificate")
        if verify_raw is not None:
            d["verify_server_certificate"] = verify_raw.lower() == "yes"
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_kerberos_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export Kerberos server profiles from server-profile/kerberos (vsys + shared).

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept (#122). Exporter-only family: no
    viewer surface exists for kerberos (parity is export ⊇ viewer).
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "server-profile/kerberos"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/kerberos_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=88,
            )
            servers.append({
                "name": srv_name,
                "host": srv.findtext("host") or srv.findtext("server") or "",
                "port": port,
            })
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_saml_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export SAML IdP server profiles from server-profile/saml (vsys + shared).

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept (#122). Exporter-only family: no
    viewer surface exists for saml (parity is export ⊇ viewer).

    Requires entity_id, certificate, sso_url, and sso_bindings in SCM.
    Profiles missing required fields are included as-is; push will fail
    gracefully if the SCM certificate object doesn't exist.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "server-profile/saml"):
        name = entry.get("name", "")
        entity_id = entry.findtext("entity-id") or ""
        certificate = entry.findtext("certificate") or ""
        sso_url = entry.findtext("sso-url") or ""
        sso_bindings_raw = entry.findtext("sso-bindings") or "post"
        sso_bindings = sso_bindings_raw if sso_bindings_raw in ("post", "redirect") else "post"
        slo_bindings_raw = entry.findtext("slo-bindings")
        d: dict = {"name": name}
        if entity_id:
            d["entity_id"] = entity_id
        if certificate:
            d["certificate"] = certificate
        if sso_url:
            d["sso_url"] = sso_url
        d["sso_bindings"] = sso_bindings
        if slo_bindings_raw and slo_bindings_raw in ("post", "redirect"):
            d["slo_bindings"] = slo_bindings_raw
        max_skew = _parse_int(
            entry.findtext("max-clock-skew"),
            object_path=f"objects/saml_server_profiles/{name}",
            field="max-clock-skew",
        )
        if max_skew is not None:
            d["max_clock_skew"] = max_skew
        validate_raw = entry.findtext("validate-idp-certificate")
        if validate_raw is not None:
            d["validate_idp_certificate"] = validate_raw.lower() == "yes"
        want_signed_raw = entry.findtext("want-auth-requests-signed")
        if want_signed_raw is not None:
            d["want_auth_requests_signed"] = want_signed_raw.lower() == "yes"
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_gp_gateways(vsys_root) -> list[dict]:
    """Export GlobalProtect gateways from vsys/global-protect/global-protect-gateway.

    v1 scope mirrors what the TUI already surfaces (parsers/globalprotect.py::
    render_gp_gateways()), vetted against real data in 440-config.xml and
    uas-config.xml: name, ssl_tls_service_profile, tunnel_mode, remote_user_tunnel,
    plus the actual client-auth entries (name/os/authentication-profile/etc.) since
    their structure is flat and consistent across both real configs.

    Known limitations — intentionally NOT exported in this pass (full HIP-profile /
    DHCP-pool / satellite-config fidelity is out of scope for v1):
      - roles (login lifetime / inactivity logout / notification messages)
      - remote-user-tunnel-configs (per-tunnel auth-override, source-address/user,
        ip-pool, os restrictions)
      - gp-gw-dhcp (DHCP pool settings for the tunnel interface)
      - log-setting / log-success (logging configuration)
    These are real, present in the source data, but deferred until a follow-up
    pass — they are not silently dropped, just out of scope for v1.
    """
    out = []
    if vsys_root is None:
        return out
    container = vsys_root.find("global-protect/global-protect-gateway")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}

        ssl_profile = entry.findtext("ssl-tls-service-profile")
        if ssl_profile:
            d["ssl_tls_service_profile"] = ssl_profile

        tunnel_mode = entry.findtext("tunnel-mode")
        d["tunnel_mode"] = (tunnel_mode or "no").lower() == "yes"

        remote_user_tunnel = entry.findtext("remote-user-tunnel")
        if remote_user_tunnel:
            d["remote_user_tunnel"] = remote_user_tunnel

        client_auth_entries = []
        for ca_entry in entry.findall("client-auth/entry"):
            ca_name = ca_entry.get("name", "")
            ca: dict = {"name": ca_name}
            os_val = ca_entry.findtext("os")
            if os_val:
                ca["os"] = os_val
            auth_profile = ca_entry.findtext("authentication-profile")
            if auth_profile:
                ca["authentication_profile"] = auth_profile
            auth_message = ca_entry.findtext("authentication-message")
            if auth_message:
                ca["authentication_message"] = auth_message
            cred_required = ca_entry.findtext("user-credential-or-client-cert-required")
            if cred_required is not None:
                ca["user_credential_or_client_cert_required"] = cred_required.lower() == "yes"
            auto_passcode = ca_entry.findtext("auto-retrieve-passcode")
            if auto_passcode is not None:
                ca["auto_retrieve_passcode"] = auto_passcode.lower() == "yes"
            username_label = ca_entry.findtext("username-label")
            if username_label:
                ca["username_label"] = username_label
            password_label = ca_entry.findtext("password-label")
            if password_label:
                ca["password_label"] = password_label
            client_auth_entries.append(ca)

        if client_auth_entries:
            d["client_auth"] = client_auth_entries
        d["client_auth_count"] = len(client_auth_entries)

        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def export_ssl_profiles(shared_root) -> list[dict]:
    """Export SSL/TLS Service Profiles from shared/ssl-tls-service-profile.

    Mirrors what the TUI already surfaces (parsers/ssl_profiles.py::render_ssl_profiles()):
    name, certificate, min_version, and max_version. The certificate is a reference by
    name only — the caller is expected to surface a migration_warning since the
    referenced certificate object must exist in SCM before the push will succeed
    (same pattern as export_saml_server_profiles()).

    Known limitation — cipher suite flags intentionally out of scope: PAN-OS also
    carries per-profile cipher suite restriction flags under protocol-settings
    (keyxchg-algo-*, enc-algo-*, auth-algo-*). Checked the scm-mcp SDK
    (scm.models.security.decryption_profiles.SSLProtocolSettings) — it supports
    exactly this set of boolean flags, but only for Decryption Profiles. As of this
    SDK version there is no SSL/TLS Service Profile model at all, so there is no
    supported field to push these flags into for this object type. They are left out
    here as a documented limitation rather than silently dropped; recreate cipher
    suite restrictions manually in SCM after migration if they matter for a profile.
    """
    out = []
    if shared_root is None:
        return out
    container = shared_root.find("ssl-tls-service-profile")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        if not name:
            continue
        d: dict = {"name": name}
        certificate = entry.findtext("certificate") or ""
        if certificate:
            d["certificate"] = certificate
        min_ver = entry.findtext("protocol-settings/min-version") or ""
        if min_ver:
            d["min_version"] = min_ver
        max_ver = entry.findtext("protocol-settings/max-version") or ""
        if max_ver:
            d["max_version"] = max_ver
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


_DEVICE_SYSTEM_PATH = "devices/entry/deviceconfig/system"


def _mgmt_from_el(sys_el) -> dict:
    d: dict = {}

    ip = sys_el.findtext("ip-address")
    if ip:
        d["ip_address"] = ip.strip()
    netmask = sys_el.findtext("netmask")
    if netmask:
        d["netmask"] = netmask.strip()
    gateway = sys_el.findtext("default-gateway")
    if gateway:
        d["default_gateway"] = gateway.strip()
    if sys_el.find("type/static") is not None:
        d["type"] = "static"
    elif sys_el.find("type/dhcp-client") is not None:
        d["type"] = "dhcp-client"

    # permitted_ip stays a flat list of strings for backward compatibility with
    # downstream consumers (e.g. scm-mcp's device-setup push, which forwards
    # this list verbatim to the SCM management-interface API). Per-entry
    # descriptions are exported separately so operationally useful context
    # isn't silently dropped.
    permitted = []
    descriptions = {}
    for e in sys_el.findall("permitted-ip/entry"):
        name = e.get("name", "")
        if not name:
            continue
        permitted.append(name)
        desc = e.findtext("description")
        if desc and desc.strip():
            descriptions[name] = desc.strip()
    if permitted:
        d["permitted_ip"] = permitted
    if descriptions:
        d["permitted_ip_descriptions"] = descriptions

    for flag, xml_flag in (
        ("ssh", "disable-ssh"),
        ("https", "disable-https"),
        ("telnet", "disable-telnet"),
        ("http", "disable-http"),
    ):
        val = sys_el.findtext(f"service/{xml_flag}")
        if val is not None:
            d[flag] = val.strip().lower() != "yes"

    for xml_field, key in (("ssh-port", "ssh_port"), ("https-port", "https_port")):
        val = _parse_int(
            sys_el.findtext(xml_field),
            object_path="device_setup/management_interface",
            field=xml_field,
        )
        if val is not None:
            d[key] = val
    return d


def _svc_from_el(sys_el) -> dict:
    d: dict = {}
    ntp_primary = sys_el.findtext("ntp-servers/primary-ntp-server/ntp-server-address")
    if ntp_primary:
        d["ntp_primary"] = ntp_primary.strip()
    ntp_secondary = sys_el.findtext("ntp-servers/secondary-ntp-server/ntp-server-address")
    if ntp_secondary:
        d["ntp_secondary"] = ntp_secondary.strip()
    dns_primary = sys_el.findtext("dns-setting/servers/primary")
    if dns_primary:
        d["dns_primary"] = dns_primary.strip()
    dns_secondary = sys_el.findtext("dns-setting/servers/secondary")
    if dns_secondary:
        d["dns_secondary"] = dns_secondary.strip()
    banner = sys_el.findtext("login-banner")
    if banner:
        d["login_banner"] = banner.strip()
    update_server = sys_el.findtext("update-server")
    if update_server:
        d["update_server"] = update_server.strip()
    return d


def _routes_from_el(sys_el) -> list[dict]:
    out = []
    for entry in sys_el.findall("route/service/entry"):
        name = entry.get("name", "")
        if not name:
            continue
        iface = entry.findtext("source/interface") or ""
        src_ip = entry.findtext("source/address") or ""
        d: dict = {"service": name}
        if iface:
            d["interface"] = iface
        if src_ip:
            d["source_ip"] = src_ip
        out.append(d)
    for entry in sys_el.findall("route/destination/entry"):
        name = entry.get("name", "")
        if not name:
            continue
        iface = entry.findtext("source/interface") or ""
        src_ip = entry.findtext("source/address") or ""
        d = {"destination": name}
        if iface:
            d["interface"] = iface
        if src_ip:
            d["source_ip"] = src_ip
        out.append(d)
    return out


def export_management_interface(root) -> dict:
    """Export management interface config from deviceconfig/system."""
    sys_el = root.find(_DEVICE_SYSTEM_PATH)
    if sys_el is None:
        return {}
    return _mgmt_from_el(sys_el)


def export_service_settings(root) -> dict:
    """Export NTP, DNS, login-banner, and update-server from deviceconfig/system."""
    sys_el = root.find(_DEVICE_SYSTEM_PATH)
    if sys_el is None:
        return {}
    return _svc_from_el(sys_el)


def export_service_routes(root) -> list[dict]:
    """Export per-service routing entries from deviceconfig/system/route."""
    sys_el = root.find(_DEVICE_SYSTEM_PATH)
    if sys_el is None:
        return []
    return _routes_from_el(sys_el)


def export_device_setup(root) -> tuple[dict, dict, list[dict]]:
    """Export all three device setup sections with a single XPath traversal.

    Returns (management_interface, service_settings, service_routes).
    """
    sys_el = root.find(_DEVICE_SYSTEM_PATH)
    if sys_el is None:
        return {}, {}, []
    return _mgmt_from_el(sys_el), _svc_from_el(sys_el), _routes_from_el(sys_el)


_HA_PATH = "devices/entry/deviceconfig/high-availability"

_HA_INTERFACE_TAGS = ("ha1", "ha1-backup", "ha2", "ha2-backup", "ha3")


def _ha_iface_from_el(iface_el) -> dict:
    d: dict = {}
    port = iface_el.findtext("port")
    if port:
        d["port"] = port.strip()
    ip_address = iface_el.findtext("ip-address")
    if ip_address:
        d["ip_address"] = ip_address.strip()
    netmask = iface_el.findtext("netmask")
    if netmask:
        d["netmask"] = netmask.strip()
    return d


def export_high_availability(root) -> dict:
    """Export HA pairing config from deviceconfig/high-availability.

    Only returns data when HA is enabled — the goal is visibility into the
    fact that this firewall is HA-paired (group id, peer, mode, election
    priority, HA1/HA2/HA3 interface bindings), not a full push path. SCM's
    folder-scoped migration has no mechanism to configure HA pairing, so
    the caller is expected to always surface a migration_warning alongside
    this data.
    """
    ha_el = root.find(_HA_PATH)
    if ha_el is None:
        return {}
    if (ha_el.findtext("enabled") or "").strip().lower() != "yes":
        return {}

    d: dict = {"enabled": True}

    group_el = ha_el.find("group")
    if group_el is not None:
        group_id_raw = (group_el.findtext("group-id") or "").strip()
        if group_id_raw:
            parsed_gid = _parse_int(group_id_raw)
            d["group_id"] = parsed_gid if parsed_gid is not None else group_id_raw
        description = group_el.findtext("description")
        if description:
            d["description"] = description.strip()
        peer_ip = group_el.findtext("peer-ip")
        if peer_ip:
            d["peer_ip"] = peer_ip.strip()
        mode_el = group_el.find("mode")
        if mode_el is not None and len(mode_el):
            d["mode"] = mode_el[0].tag
        priority_raw = (group_el.findtext("election-option/device-priority") or "").strip()
        if priority_raw:
            parsed_prio = _parse_int(priority_raw)
            d["election_priority"] = (
                parsed_prio if parsed_prio is not None else priority_raw
            )

    interface_el = ha_el.find("interface")
    interfaces: dict = {}
    if interface_el is not None:
        for tag in _HA_INTERFACE_TAGS:
            iface_el = interface_el.find(tag)
            if iface_el is None:
                continue
            iface = _ha_iface_from_el(iface_el)
            if iface:
                interfaces[tag.replace("-", "_")] = iface
    if interfaces:
        d["interfaces"] = interfaces

    return d


def export_tacacs_server_profiles(vsys_root, shared_root=None) -> list[dict]:
    """Export TACACS+ server profiles from server-profile/tacacs-plus (vsys + shared).

    Merges vsys and shared scopes (vsys entries first, issue #107); same-name
    entries in both scopes are both kept (#122). Exporter-only family: no
    viewer surface exists for tacacs (parity is export ⊇ viewer).

    Secrets are encrypted in PAN-OS XML — replaced with MIGRATION-PLACEHOLDER-SECRET.
    """
    out = []
    for entry, _ in iter_entries(vsys_root, shared_root, "server-profile/tacacs-plus"):
        name = entry.get("name", "")
        servers = []
        for srv in entry.findall("server/entry"):
            srv_name = srv.get("name", "")
            port = _parse_int(
                srv.findtext("port"),
                object_path=f"objects/tacacs_server_profiles/{name}",
                field=f"server/{srv_name}/port",
                default=49,
            )
            servers.append({
                "name": srv_name,
                "address": srv.findtext("address") or "",
                "port": port,
                "secret": "MIGRATION-PLACEHOLDER-SECRET",
            })
        d: dict = {"name": name}
        if servers:
            d["server"] = servers
        proto_raw = entry.findtext("protocol")
        if proto_raw:
            proto_upper = proto_raw.upper()
            if proto_upper in ("CHAP", "PAP"):
                d["protocol"] = proto_upper
        timeout = _parse_int(
            entry.findtext("timeout"),
            object_path=f"objects/tacacs_server_profiles/{name}",
            field="timeout",
        )
        if timeout is not None:
            d["timeout"] = timeout
        single_conn_raw = entry.findtext("use-single-connection")
        if single_conn_raw is not None:
            d["use_single_connection"] = single_conn_raw.lower() == "yes"
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def _parse_qos_bandwidth(
    el: Element, *, object_path: str | None = None, field_prefix: str = ""
) -> dict:
    """Parse egress-guaranteed/egress-max bandwidth values off an element,
    if present. Used for both the aggregate (mbps/percentage) level and the
    optional per-class 'bandwidth' wrapper."""
    out: dict = {}
    for scm_key, xml_tag in (
        ("egress_guaranteed", "egress-guaranteed"),
        ("egress_max", "egress-max"),
    ):
        val = _parse_int(
            el.findtext(xml_tag),
            object_path=object_path,
            field=f"{field_prefix}{xml_tag}",
        )
        if val is not None:
            out[scm_key] = val
    return out


def export_qos_interface_profiles(network_root) -> list[dict]:
    """Export interface-level QoS bandwidth/priority profiles from
    network/qos/profile.

    This is a distinct PAN-OS construct from export_qos_rules(), which
    exports the vsys **policy** QoS rules (rulebase match criteria ->
    DSCP/class marking). network/qos/profile instead defines the
    class-bandwidth allocation profile applied to a physical interface's
    QoS settings — same "QoS" name, completely separate object.
    """
    out = []
    if network_root is None:
        return out
    container = network_root.find("qos/profile")
    if container is None:
        return out
    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}

        cbt_el = entry.find("class-bandwidth-type")
        if cbt_el is not None:
            for bandwidth_type in ("mbps", "percentage"):
                bw_el = cbt_el.find(bandwidth_type)
                if bw_el is None:
                    continue
                d["bandwidth_type"] = bandwidth_type
                d.update(_parse_qos_bandwidth(
                    bw_el,
                    object_path=f"network/qos_profiles/{name}",
                    field_prefix=f"{bandwidth_type}/",
                ))

                classes = []
                class_container = bw_el.find("class")
                if class_container is not None:
                    for cls_entry in class_container.findall("entry"):
                        cls_name = cls_entry.get("name", "")
                        cls_d: dict = {"name": cls_name}
                        priority = cls_entry.findtext("priority")
                        if priority:
                            cls_d["priority"] = priority
                        # bandwidth may be a nested wrapper or direct children
                        cls_bw_el = cls_entry.find("bandwidth")
                        cls_bw = _parse_qos_bandwidth(
                            cls_bw_el if cls_bw_el is not None else cls_entry,
                            object_path=f"network/qos_profiles/{name}",
                            field_prefix=f"{bandwidth_type}/class/{cls_name}/",
                        )
                        cls_d.update(cls_bw)
                        classes.append(cls_d)
                classes.sort(key=lambda c: c["name"].lower())
                if classes:
                    d["classes"] = classes
                break  # only one bandwidth-type child (mbps/percentage) is present
        out.append(d)
    out.sort(key=lambda x: x["name"].lower())
    return out


def _threshold_entry(el, *, field_prefix: str = "") -> dict:
    """Read an <enabled>/<threshold> pair from a botnet http-detection element."""
    d: dict = {}
    enabled_raw = el.findtext("enabled")
    if enabled_raw is not None:
        d["enabled"] = enabled_raw.strip().lower() == "yes"
    threshold = _parse_int(
        el.findtext("threshold"),
        object_path="shared/botnet_report",
        field=f"{field_prefix}threshold",
    )
    if threshold is not None:
        d["threshold"] = threshold
    return d


def _unknown_proto_entry(el, *, field_prefix: str = "") -> dict:
    """Read destinations/sessions-per-hour and session-length from a botnet
    unknown-tcp/unknown-udp element."""
    d: dict = {}
    for xml_field, key in (
        ("destinations-per-hour", "destinations_per_hour"),
        ("sessions-per-hour", "sessions_per_hour"),
    ):
        val = _parse_int(
            el.findtext(xml_field),
            object_path="shared/botnet_report",
            field=f"{field_prefix}{xml_field}",
        )
        if val is not None:
            d[key] = val
    length_el = el.find("session-length")
    if length_el is not None:
        length: dict = {}
        for xml_field, key in (
            ("maximum-bytes", "maximum_bytes"),
            ("minimum-bytes", "minimum_bytes"),
        ):
            val = _parse_int(
                length_el.findtext(xml_field),
                object_path="shared/botnet_report",
                field=f"{field_prefix}session-length/{xml_field}",
            )
            if val is not None:
                length[key] = val
        if length:
            d["session_length"] = length
    return d


def export_botnet_report(shared_root) -> dict:
    """Export the Botnet/C2 traffic report config from shared/botnet.

    Corresponds to Monitor > PDF Reports > Botnet in PAN-OS. SCM/Strata Logging
    Service has no direct equivalent object for this — exported for reference
    only, not as a pushable object (see the migration_warning emitted by
    build_export(), which follows the same pattern as dos_protection profiles).
    """
    if shared_root is None:
        return {}
    botnet_el = shared_root.find("botnet")
    if botnet_el is None:
        return {}

    d: dict = {}

    config_el = botnet_el.find("configuration")
    if config_el is not None:
        config: dict = {}

        http_el = config_el.find("http")
        if http_el is not None:
            http: dict = {}
            for xml_field, key in (
                ("dynamic-dns", "dynamic_dns"),
                ("malware-sites", "malware_sites"),
                ("recent-domains", "recent_domains"),
                ("ip-domains", "ip_domains"),
                ("executables-from-unknown-sites", "executables_from_unknown_sites"),
            ):
                el = http_el.find(xml_field)
                if el is None:
                    continue
                entry = _threshold_entry(el, field_prefix=f"http/{xml_field}/")
                if entry:
                    http[key] = entry
            if http:
                config["http"] = http

        irc_raw = config_el.findtext("other-applications/irc")
        if irc_raw is not None:
            config["other_applications"] = {"irc": irc_raw.strip().lower() == "yes"}

        unknown_el = config_el.find("unknown-applications")
        if unknown_el is not None:
            unknown: dict = {}
            for xml_field, key in (
                ("unknown-tcp", "unknown_tcp"),
                ("unknown-udp", "unknown_udp"),
            ):
                proto_el = unknown_el.find(xml_field)
                if proto_el is None:
                    continue
                proto = _unknown_proto_entry(
                    proto_el, field_prefix=f"unknown-applications/{xml_field}/"
                )
                if proto:
                    unknown[key] = proto
            if unknown:
                config["unknown_applications"] = unknown

        if config:
            d["configuration"] = config

    report_el = botnet_el.find("report")
    if report_el is not None:
        report: dict = {}
        topn = _parse_int(
            report_el.findtext("topn"),
            object_path="shared/botnet_report",
            field="report/topn",
        )
        if topn is not None:
            report["topn"] = topn
        scheduled_raw = report_el.findtext("scheduled")
        if scheduled_raw is not None:
            report["scheduled"] = scheduled_raw.strip().lower() == "yes"
        if report:
            d["report"] = report

    return d


def export_certificates(shared_root: Element | None) -> tuple[list[dict], list[str]]:
    """Export certificates from shared/certificate.

    Mirrors the field selection in parsers/certificates.py::render_certificates().

    SECURITY: PAN-OS certificate entries may carry a <private-key> element.
    That value must NEVER be read, stored, or exported — the export JSON is a
    portable artifact with a different trust boundary than PAN-OS's own
    encrypted config store. We only check whether the element is *present*
    (entry.find(...) is not None) to flag it for a migration_warning; its
    text is never accessed. This follows the same "do not carry secret
    material through export" pattern used for RADIUS/LDAP/TACACS+ secrets.

    Returns (certificates, names_with_private_key) — the second list is used
    by build_export() to emit a migration_warning listing which certificates
    need their private key re-imported into SCM through a secure/manual
    channel.
    """
    out: list[dict] = []
    names_with_private_key: list[str] = []
    if shared_root is None:
        return out, names_with_private_key
    container = shared_root.find("certificate")
    if container is None:
        return out, names_with_private_key

    for entry in container.findall("entry"):
        name = entry.get("name", "")
        d: dict = {"name": name}

        common_name = entry.findtext("common-name")
        if common_name:
            d["common_name"] = common_name
        issuer = entry.findtext("issuer")
        if issuer:
            d["issuer"] = issuer
        subject = entry.findtext("subject")
        if subject:
            d["subject"] = subject
        not_valid_before = entry.findtext("not-valid-before")
        if not_valid_before:
            d["not_valid_before"] = not_valid_before
        not_valid_after = entry.findtext("not-valid-after")
        if not_valid_after:
            d["not_valid_after"] = not_valid_after
        ca_raw = entry.findtext("ca")
        if ca_raw is not None:
            d["ca"] = ca_raw.strip().lower() == "yes"
        algorithm = entry.findtext("algorithm")
        if algorithm:
            d["algorithm"] = algorithm
        public_key = entry.findtext("public-key")
        if public_key:
            d["public_key"] = public_key

        # Do NOT read private-key's value — only detect presence.
        if entry.find("private-key") is not None:
            names_with_private_key.append(name)

        out.append(d)

    out.sort(key=lambda x: x["name"].lower())
    names_with_private_key.sort(key=lambda x: x.lower())
    return out, names_with_private_key
