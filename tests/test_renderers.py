"""Per-renderer happy-path render assertions (issue #80, AC3).

Every renderer module in parsers/ (33 modules, 40 render functions) gets at
least one populated-fixture render assertion, so a wrong-root/missing-field
regression like #9 fails the suite instead of silently rendering an empty
table. Each render function is also exercised with None roots (empty
containers) and must emit its documented empty-state message.

The RENDERERS table is the contract: a structural test asserts it covers
every renderer module, so adding a new module without a test fails CI.

Root conventions (mirrors panparser.load_config/find_roots):
- v  = vsys root   (rulebase/*, address, zone, profiles/*, global-protect, ...)
- s  = shared root (shared objects: certificates, server profiles, ...)
- n  = network root (devices/entry/network: interfaces, VRs, tunnels, ...)
- vs = merged vsys+shared renderers

zones is rendered from the VSYS root here — the CLI path fixed by #9. The
TUI's zones tab had the same wrong-root defect (#89); it is fixed and
guarded in test_tui_smoke.py / test_data_getters.py.
"""

from __future__ import annotations

import importlib
import io
from pathlib import Path

import pytest
from rich.console import Console

from parsers import (
    addresses,
    app_override,
    applications,
    auth_profiles,
    auth_rules,
    bgp,
    certificates,
    decryption,
    dhcp,
    dos,
    globalprotect,
    ike,
    interfaces,
    ipsec,
    monitor_profiles,
    nat,
    ospf,
    pbf,
    profiles,
    qos_profiles,
    qos_rules,
    redist,
    routing,
    security,
    server_profiles,
    services,
    ssl_profiles,
    tags,
    url_categories,
    virtual_wire,
    vlans,
    zone_protection,
    zones,
)
from parsers._helpers import scope_label
from viewer_harness import render_text, sample_roots_for

# (module, render_fn, roots spec, populated markers, empty-state message)
RENDERERS = [
    (addresses, addresses.render_addresses, "vs",
     ["host-web", "shared-dns", "range-printers", "updates.example.com"],
     "No address objects found."),
    (addresses, addresses.render_address_groups, "vs",
     ["grp-static", "grp-dynamic", "grp-shared"],
     "No address groups found."),
    (applications, applications.render_applications, "vs",
     ["app-custom", "app-shared"],
     "No custom applications found."),
    (applications, applications.render_application_groups, "vs",
     ["app-grp-custom", "app-grp-shared"],
     "No application groups found."),
    (applications, applications.render_application_filters, "vs",
     ["app-filter-risky", "app-filter-shared"],
     "No application filters found."),
    (app_override, app_override.render_app_override_rules, "v",
     ["app-ov-1", "app-ov-off"],
     "No vsys configuration found."),
    (auth_profiles, auth_profiles.render_auth_profiles, "vs",
     ["auth-local", "auth-nomethod", "auth-vsys"],
     "No authentication profiles found."),
    (auth_rules, auth_rules.render_auth_rules, "v",
     ["auth-rule-1", "auth-rule-off"],
     "No vsys configuration found."),
    (bgp, bgp.render_bgp_peers, "n",
     ["vr-default", "pg-external", "peer-1"],
     "No network configuration found."),
    (certificates, certificates.render_certificates, "s",
     ["vpn-cert", "ca-cert"],
     "No shared configuration found."),
    (decryption, decryption.render_decryption_rules, "v",
     ["decrypt-web", "decrypt-off"],
     "No vsys configuration found."),
    (dhcp, dhcp.render_dhcp_servers, "n",
     ["ethernet1/3", "10.30.30.10-10.30.30.100"],
     "No network configuration found."),
    (dos, dos.render_dos_rules, "v",
     ["dos-protect", "dos-classified", "dos-bare"],
     "No vsys configuration found."),
    (globalprotect, globalprotect.render_gp_gateways, "v",
     ["gp-gw-1"],
     "No vsys configuration found."),
    (globalprotect, globalprotect.render_gp_portals, "v",
     ["gp-portal-1"],
     "No vsys configuration found."),
    (ike, ike.render_ike_gateways, "n",
     ["ike-gw-1", "ike-gw-cert"],
     "No network configuration found."),
    (ike, ike.render_ike_crypto, "n",
     ["ike-crypto-1", "ike-crypto-nolife"],
     "No network configuration found."),
    (ike, ike.render_ipsec_crypto, "n",
     ["ipsec-crypto-1"],
     "No network configuration found."),
    (interfaces, interfaces.render_interfaces, "n",
     ["ethernet1/1", "ethernet1/1.10", "loopback.5", "ae1", "vlan.100"],
     "No network configuration found."),
    (ipsec, ipsec.render_ipsec_tunnels, "n",
     ["ipsec-vpn-1", "ipsec-vpn-2", "ipsec-vpn-mon-off"],
     "No network configuration found."),
    (monitor_profiles, monitor_profiles.render_monitor_profiles, "n",
     ["mon-default"],
     "No network configuration found."),
    (nat, nat.render_nat_rules, "v",
     ["nat-dipp-iface", "nat-static", "nat-dst", "nat-dyn-dst", "nat-none"],
     "No vsys configuration found."),
    (ospf, ospf.render_ospf_areas, "n",
     ["vr-default", "0.0.0.0", "ethernet1/1", "loopback.5"],
     "No network configuration found."),
    (pbf, pbf.render_pbf_rules, "v",
     ["pbf-forward", "pbf-discard", "pbf-noaction"],
     "No vsys configuration found."),
    (profiles, profiles.render_profiles, "vs",
     ["av-default", "av-shared", "as-default", "vp-default", "wf-default",
      "decrypt-profile", "decrypt-shared", "dns-default", "dns-shared"],
     "No security profiles found."),
    (qos_profiles, qos_profiles.render_qos_interface_profiles, "n",
     ["qos-egress", "class1"],
     "No network configuration found."),
    (qos_rules, qos_rules.render_qos_rules, "v",
     ["qos-rule-1", "qos-rule-noaction"],
     "No vsys configuration found."),
    (redist, redist.render_redist_profiles, "n",
     ["rp-static", "rp-connected", "rp-static-v6", "IPv6"],
     "No network configuration found."),
    (routing, routing.render_routing, "n",
     ["vr-default", "blackhole", "to-vr-branch", "via-tunnel"],
     "No network configuration found."),
    (security, security.render_security_rules, "v",
     ["allow-web", "deny-all", "allow-open"],
     "No vsys configuration found."),
    (server_profiles, server_profiles.render_server_profiles, "vs",
     ["ldap-main", "radius-main", "syslog-main", "snmp-main", "email-main", "http-main", "radius-vsys"],
     "No server profiles found."),
    (services, services.render_services, "vs",
     ["svc-https", "svc-shared-ntp", "svc-sctp"],
     "No service objects found."),
    (services, services.render_service_groups, "vs",
     ["svc-grp-web", "svc-grp-shared"],
     "No service groups found."),
    (ssl_profiles, ssl_profiles.render_ssl_profiles, "s",
     ["ssl-default"],
     "No shared configuration found."),
    (tags, tags.render_tags, "vs",
     ["tag-prod", "tag-global", "tag-nocolor"],
     "No tags found."),
    (url_categories, url_categories.render_url_categories, "v",
     ["url-custom"],
     "No vsys configuration found."),
    (virtual_wire, virtual_wire.render_virtual_wires, "n",
     ["vw-1", "ethernet1/4"],
     "No network configuration found."),
    (vlans, vlans.render_vlans, "n",
     ["vlan-blue", "vlan.100"],
     "No network configuration found."),
    (zone_protection, zone_protection.render_zone_protection, "n",
     ["zpp-strict", "zpp-loose"],
     "No network configuration found."),
    (zones, zones.render_zones, "v",
     ["trust", "untrust", "ethernet1/1", "zpp-strict"],
     "No vsys configuration found."),
]

_IDS = [f"{mod.__name__.split('.')[-1]}:{fn.__name__}" for mod, fn, *_ in RENDERERS]


@pytest.mark.parametrize("mod,fn,roots_spec,markers,empty_msg", RENDERERS, ids=_IDS)
def test_renderer_populated(mod, fn, roots_spec, markers, empty_msg):
    """Happy path: every marker from the sample fixture appears in output."""
    text = render_text(fn, *sample_roots_for(roots_spec))
    for marker in markers:
        assert marker in text, f"{fn.__name__}: missing {marker!r}\n{text}"
    assert empty_msg not in text


@pytest.mark.parametrize("mod,fn,roots_spec,markers,empty_msg", RENDERERS, ids=_IDS)
def test_renderer_empty_roots(mod, fn, roots_spec, markers, empty_msg):
    """None roots (absent containers) render the documented empty state."""
    text = render_text(fn, *([None] * len(roots_spec)))
    assert empty_msg in text
    for marker in markers:
        assert marker not in text


def test_every_renderer_module_has_a_test():
    """Structural guard: a new parsers/ renderer module without a RENDERERS
    entry fails here, keeping AC3's per-module coverage honest."""
    parsers_dir = Path(__file__).resolve().parent.parent / "parsers"
    modules = {
        p.stem for p in parsers_dir.glob("*.py")
        if p.stem not in ("__init__", "_data", "_helpers", "_devicegroup")
    }
    covered = {mod.__name__.split(".")[-1] for mod, *_ in RENDERERS}
    assert covered == modules, f"untested renderer modules: {modules - covered}"
    assert len(modules) == 33


def test_grep_narrows_rendered_rows():
    """The shared grep filter keeps matching rows and drops the rest."""
    text = render_text(addresses.render_addresses, *sample_roots_for("vs"), grep="host-web")
    assert "host-web" in text
    assert "shared-dns" not in text
    assert "range-printers" not in text
    # Case-insensitive match on any cell (here: the address value).
    text = render_text(security.render_security_rules, *sample_roots_for("v"), grep="DENY")
    assert "deny-all" in text
    assert "allow-web" not in text


def test_grep_matching_nothing_renders_empty_state():
    text = render_text(addresses.render_addresses, *sample_roots_for("vs"), grep="zzz-no-match")
    assert "No address objects found." in text
    assert "host-web" not in text


def test_ipsec_tunnel_monitor_enable_no_renders_no():
    """Tunnel Monitor follows tunnel-monitor/enable, not element presence."""
    text = render_text(
        ipsec.render_ipsec_tunnels, *sample_roots_for("n"), grep="ipsec-vpn-mon-off",
    )
    assert "ipsec-vpn-mon-off" in text
    assert "ipsec-vpn-1" not in text
    assert "yes" not in text
    assert "no" in text


# (#118) PBF/DoS were the last exported rule families whose disabled state
# was invisible in the CLI. Same literal (disabled) name marker as security/nat.
@pytest.mark.parametrize("fn,disabled_rule,enabled_rules", [
    (dos.render_dos_rules, "dos-classified", ("dos-protect", "dos-bare")),
    (pbf.render_pbf_rules, "pbf-discard", ("pbf-forward", "pbf-noaction")),
], ids=["dos", "pbf"])
def test_disabled_rule_renders_marker(fn, disabled_rule, enabled_rules):
    """#118 regression: the disabled row renders the literal "(disabled)"
    name marker; enabled rows stay unmarked. Asserted on rendered text
    (render_text), not the markup source string — a markup-string assertion
    would keep passing with the bug (same discipline as #115)."""
    text = render_text(fn, *sample_roots_for("v"))
    assert f"{disabled_rule} (disabled)" in text, text
    for name in enabled_rules:
        assert f"{name} (disabled)" not in text, text


def test_profiles_renderer_decryption_and_dns_security_both_scopes():
    """#112: the CLI profiles section shows decryption + dns-security from
    vsys AND shared, with non-empty summaries in the existing style. Scope
    labels go through the same scope_label helper as every other type; the
    raw scope values are asserted at getter/TUI level (test_data_getters /
    test_tui_smoke)."""
    vsys, shared, _ = sample_roots_for("vsn")
    text = render_text(profiles.render_profiles, vsys, shared)
    assert "Decryption Profiles" in text
    assert "DNS Security Profiles" in text
    # vsys entries with their summaries and descriptions.
    assert "decrypt-profile" in text
    assert "ssl-forward-proxy, ssl-no-proxy, ssl-protocol-settings" in text
    assert "vsys decryption profile" in text
    assert "dns-default" in text
    assert "2 category(s), 1 list(s), sinkhole, 1 whitelist" in text
    # Shared entries render through the same merged path (scope_label applied).
    assert "decrypt-shared" in text
    assert "ssl-inbound-proxy" in text
    assert "shared decryption" in text
    assert "dns-shared" in text
    assert "1 list(s)" in text
    # Each root alone still renders its own scope's entries of both types.
    vsys_only = render_text(profiles.render_profiles, vsys, None)
    assert "decrypt-profile" in vsys_only and "dns-default" in vsys_only
    assert "decrypt-shared" not in vsys_only and "dns-shared" not in vsys_only
    shared_only = render_text(profiles.render_profiles, None, shared)
    assert "decrypt-shared" in shared_only and "dns-shared" in shared_only
    assert "decrypt-profile" not in shared_only and "dns-default" not in shared_only


def test_nat_renderer_dynamic_destination_translation():
    """CLI NAT renderer classifies and displays <dynamic-destination-translation>
    rules identically to static <destination-translation>, with static winning
    when both containers exist."""
    import xml.etree.ElementTree as ET

    # Shared fixture rule: DIPP + dynamic-destination-translation -> src+dst
    sample_out = render_text(
        nat.render_nat_rules, *sample_roots_for("v"), grep="nat-dyn-dst",
    )
    assert "nat-dyn-dst" in sample_out
    assert "src+dst" in sample_out
    assert "src-nat" not in sample_out
    assert "dst-nat → 10.25.36.72" in sample_out
    assert "DIPP (ethernet1/1)" in sample_out
    assert sample_out.index("dst-nat → 10.25.36.72") < sample_out.index("DIPP (ethernet1/1)")

    # Dynamic-only with port, and static-vs-dynamic precedence
    vsys = ET.fromstring(
        "<vsys><rulebase><nat><rules>"
        "<entry name='dyn-only'>"
        "<dynamic-destination-translation>"
        "<translated-address>10.25.36.72</translated-address>"
        "<translated-port>8443</translated-port>"
        "</dynamic-destination-translation>"
        "</entry>"
        "<entry name='both-dst'>"
        "<destination-translation>"
        "<translated-address>10.1.1.10</translated-address>"
        "</destination-translation>"
        "<dynamic-destination-translation>"
        "<translated-address>10.25.36.99</translated-address>"
        "</dynamic-destination-translation>"
        "</entry>"
        "</rules></nat></rulebase></vsys>"
    )
    dyn_out = render_text(nat.render_nat_rules, vsys, grep="dyn-only")
    assert "dyn-only" in dyn_out
    assert "dst-nat → 10.25.36.72:8443" in dyn_out
    assert "src-nat" not in dyn_out
    assert "none" not in dyn_out

    both_out = render_text(nat.render_nat_rules, vsys, grep="both-dst")
    assert "dst-nat → 10.1.1.10" in both_out
    assert "10.25.36.99" not in both_out


def test_redist_renderer_shows_both_families():
    """#144: render_redist_profiles consumes the shared family-aware getter,
    so IPv4 and IPv6 profiles both render with a visible Family column."""
    text = render_text(redist.render_redist_profiles, *sample_roots_for("n"))
    assert "Family" in text
    v4_line = next(l for l in text.splitlines()
                   if "rp-static" in l and "rp-static-v6" not in l)
    v6_line = next(l for l in text.splitlines() if "rp-static-v6" in l)
    assert "IPv4" in v4_line
    assert "IPv6" in v6_line
    # grep matches the family cell too (it is part of the rendered row).
    v6_only = render_text(redist.render_redist_profiles, *sample_roots_for("n"),
                          grep="IPv6")
    assert "rp-static-v6" in v6_only
    assert "rp-connected" not in v6_only


def test_zones_renderer_reads_vsys_root_not_network():
    """#9 regression guard: zones live under vsys. Rendering with only the
    network root must NOT show zones; rendering with the vsys root must."""
    vsys, shared, network = sample_roots_for("vsn")
    assert "trust" in render_text(zones.render_zones, vsys)
    assert "trust" not in render_text(zones.render_zones, network)


# (#115) Every renderer that labels shared rows via scope_label — table
# Scope cells and tree branch labels — paired with one shared-row marker
# from the sample fixture.
SCOPE_LABEL_CASES = [
    (addresses.render_addresses, "shared-dns"),
    (addresses.render_address_groups, "grp-shared"),
    (applications.render_applications, "app-shared"),
    (applications.render_application_groups, "app-grp-shared"),
    (applications.render_application_filters, "app-filter-shared"),
    (profiles.render_profiles, "av-shared"),
    (services.render_services, "svc-shared-ntp"),
    (services.render_service_groups, "svc-grp-shared"),
    (tags.render_tags, "tag-global"),
]


@pytest.mark.parametrize("fn,shared_marker", SCOPE_LABEL_CASES,
                         ids=[fn.__name__ for fn, _ in SCOPE_LABEL_CASES])
def test_shared_scope_cell_renders_literal_label(fn, shared_marker):
    """#115 regression: the shared row must render a literal "[shared]"
    label. scope_label's unescaped "[dim][shared][/dim]" let Rich swallow
    "[shared]" as a style tag, blanking the Scope cell in every section.
    Asserted on rendered text (render_text), not the helper's raw markup
    string — a markup-string assertion would keep passing with the bug.
    vsys rows stay blank (implicit default scope, by design)."""
    vsys, shared = sample_roots_for("vs")
    text = render_text(fn, vsys, shared)
    rows = [line for line in text.splitlines() if shared_marker in line]
    assert rows, f"{fn.__name__}: shared row {shared_marker!r} missing\n{text}"
    assert any("[shared]" in line for line in rows), (
        f"{fn.__name__}: shared row has no literal [shared] label\n{text}")
    vsys_only = render_text(fn, vsys, None)
    assert "[shared]" not in vsys_only


def test_scope_label_cases_cover_every_caller():
    """Structural guard (#115): every parsers/ module calling scope_label
    must have a case above, so a new section can't silently reintroduce
    the blank-cell bug (same pattern as test_every_renderer_module_has_a_test)."""
    parsers_dir = Path(__file__).resolve().parent.parent / "parsers"
    callers = {p.stem for p in parsers_dir.glob("*.py")
               if p.stem != "_helpers" and "scope_label(" in p.read_text()}
    covered = {fn.__module__.split(".")[-1] for fn, _ in SCOPE_LABEL_CASES}
    assert covered == callers, f"untested scope_label callers: {callers - covered}"


def test_scope_label_renders_dim_literal_brackets():
    """#115: the shared label is dim-styled literal text and vsys is "".
    Rendered through a real Rich console with ANSI output so the assertion
    covers style + text, not the markup source string."""
    buf = io.StringIO()
    console = Console(file=buf, width=80, force_terminal=True,
                      color_system="standard", highlight=False)
    console.print(scope_label("shared"))
    out = buf.getvalue()
    assert "[shared]" in out
    assert "\x1b[2m" in out  # SGR dim
    assert scope_label("vsys") == ""


# (#117) Renderers that mark disabled rules in the Name cell, paired with
# one enabled and one disabled entry name from the sample fixture.
DISABLED_MARKER_CASES = [
    (app_override.render_app_override_rules, "app-ov-1", "app-ov-off"),
    (auth_rules.render_auth_rules, "auth-rule-1", "auth-rule-off"),
    (decryption.render_decryption_rules, "decrypt-web", "decrypt-off"),
]


@pytest.mark.parametrize("fn,enabled_name,disabled_name", DISABLED_MARKER_CASES,
                         ids=[fn.__name__ for fn, *_ in DISABLED_MARKER_CASES])
def test_disabled_rule_renders_visible_marker(fn, enabled_name, disabled_name):
    """#117 regression: a disabled rule must render a visible "(disabled)"
    marker (the security/nat pattern). The old "[dim]{name} [disabled][/dim]"
    let Rich swallow "[disabled]" as an unknown style tag, so disabled rows
    were indistinguishable from enabled ones in --no-color/piped output.
    Asserted on Console-rendered text (render_text), not the markup source
    string — a source pin would keep passing with the bug. Enabled rows in
    the same render are the control: no marker."""
    (vsys,) = sample_roots_for("v")
    text = render_text(fn, vsys)
    disabled_rows = [line for line in text.splitlines() if disabled_name in line]
    assert disabled_rows, f"{fn.__name__}: disabled row {disabled_name!r} missing\n{text}"
    assert any("(disabled)" in line for line in disabled_rows), (
        f"{fn.__name__}: disabled row has no visible (disabled) marker\n{text}")
    enabled_rows = [line for line in text.splitlines() if enabled_name in line]
    assert enabled_rows, f"{fn.__name__}: enabled row {enabled_name!r} missing\n{text}"
    assert all("(disabled)" not in line for line in enabled_rows), (
        f"{fn.__name__}: enabled row must not carry the marker\n{text}")


def test_no_swallowed_disabled_markup_in_parsers():
    """Structural guard (#117): no parsers/ module may build the unescaped
    "[disabled]" markup tag — Rich consumes it as a style tag and the marker
    silently vanishes (same bug class as #115's "[shared]"). Disabled state
    renders via the literal "(disabled)" pattern instead. The TUI is exempt:
    its Text(...) constructor does not parse markup (verified control)."""
    parsers_dir = Path(__file__).resolve().parent.parent / "parsers"
    offenders = [p.stem for p in parsers_dir.glob("*.py")
                 if "[disabled]" in p.read_text()]
    assert offenders == [], f"unescaped [disabled] markup tag in: {offenders}"


def test_renderer_modules_importable():
    """All renderer modules import cleanly (no side effects at import)."""
    for mod, *_ in RENDERERS:
        assert importlib.import_module(mod.__name__) is mod


def test_rich_markup_escaped_in_address_and_group_renderers():
    """Untrusted XML fields containing Rich markup/closing tags render literally
    without raising MarkupError or stripping bracketed tokens."""
    import xml.etree.ElementTree as ET

    vsys = ET.fromstring(
        "<entry name='vsys1'>"
        "<address>"
        "<entry name='host-[red]1[/bold]'>"
        "<ip-netmask>10.0.0.1/32</ip-netmask>"
        "<description>[/bold]boom [prod]</description>"
        "</entry>"
        "</address>"
        "<address-group>"
        "<entry name='grp-[/bold]1'>"
        "<static><member>host-[red]1[/bold]</member></static>"
        "<description>[/bold]boom [prod]</description>"
        "</entry>"
        "<entry name='grp-dyn'>"
        "<dynamic><filter>[/bold]boom [prod]</filter></dynamic>"
        "</entry>"
        "</address-group>"
        "</entry>"
    )
    addr_out = render_text(addresses.render_addresses, vsys, None)
    assert "[/bold]boom [prod]" in addr_out
    assert "host-[red]1[/bold]" in addr_out

    grp_out = render_text(addresses.render_address_groups, vsys, None)
    assert "[/bold]boom [prod]" in grp_out
    assert "grp-[/bold]1" in grp_out
    assert "host-[red]1[/bold]" in grp_out


def test_rich_markup_escaped_in_rule_profile_and_tag_renderers():
    """Security rules, services, profiles, tags, and zones escape untrusted
    XML strings before passing to Rich."""
    import xml.etree.ElementTree as ET

    vsys = ET.fromstring(
        "<entry name='vsys1'>"
        "<service>"
        "<entry name='svc-[red]1'>"
        "<protocol><tcp><port>443</port></tcp></protocol>"
        "<description>[/bold]boom [prod]</description>"
        "</entry>"
        "</service>"
        "<service-group>"
        "<entry name='sgrp-[/bold]1'>"
        "<members><member>svc-[red]1</member></members>"
        "<description>[/bold]boom [prod]</description>"
        "</entry>"
        "</service-group>"
        "<tag>"
        "<entry name='tag-[/bold]1'>"
        "<color>[/bold]badcolor</color>"
        "<comments>[/bold]boom [prod]</comments>"
        "</entry>"
        "</tag>"
        "<profiles>"
        "<virus>"
        "<entry name='av-[/bold]1'>"
        "<description>[/bold]boom [prod]</description>"
        "</entry>"
        "</virus>"
        "</profiles>"
        "<zone>"
        "<entry name='zone-[/bold]1'>"
        "<network><layer3><member>eth1/1-[prod]</member></layer3></network>"
        "<zone-protection-profile>zpp-[/bold]</zone-protection-profile>"
        "<log-setting>log-[red]</log-setting>"
        "</entry>"
        "</zone>"
        "<rulebase><security><rules>"
        "<entry name='rule-[/bold]1'>"
        "<disabled>yes</disabled>"
        "<from><member>zone-[/bold]1</member></from>"
        "<to><member>any</member></to>"
        "<source><member>host-[prod]</member></source>"
        "<destination><member>any</member></destination>"
        "<application><member>web-[red]</member></application>"
        "<service><member>svc-[/bold]</member></service>"
        "<action>allow</action>"
        "<profile-setting><group><member>pg-[/bold]1</member></group></profile-setting>"
        "</entry>"
        "</rules></security></rulebase>"
        "</entry>"
    )
    assert "[/bold]boom [prod]" in render_text(services.render_services, vsys, None)
    assert "[/bold]boom [prod]" in render_text(services.render_service_groups, vsys, None)
    tag_out = render_text(tags.render_tags, vsys, None)
    assert "[/bold]boom [prod]" in tag_out
    assert "[/bold]badcolor" in tag_out
    assert "[/bold]boom [prod]" in render_text(profiles.render_profiles, vsys, None)
    zone_out = render_text(zones.render_zones, vsys)
    assert "zone-[/bold]1" in zone_out
    assert "eth1/1-[prod]" in zone_out
    sec_out = render_text(security.render_security_rules, vsys)
    assert "rule-[/bold]1 (disabled)" in sec_out
    assert "pg-[/bold]1" in sec_out


def test_cli_panel_escapes_grep_and_config_path_markup(tmp_path, monkeypatch, capsys):
    """CLI header Panel must escape untrusted paths and --grep arguments."""
    import sys
    import panparser

    cfg = tmp_path / "cfg-[red][prod].xml"
    cfg.write_text(
        "<config><devices><entry name='d'><vsys><entry name='vsys1'>"
        "<address><entry name='h1'><ip-netmask>10.0.0.1/32</ip-netmask>"
        "<description>[/bold]boom [prod]</description></entry></address>"
        "</entry></vsys></entry></devices></config>",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setattr(
        sys, "argv",
        ["panparser", cfg.name, "-s", "addresses", "--grep", "[/bold]boom", "--no-color"],
    )
    panparser.main()
    out = capsys.readouterr().out
    assert "cfg-[red][prod].xml" in out
    assert "grep: [/bold]boom" in out
    assert "[/bold]boom [prod]" in out
