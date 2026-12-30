#!/usr/bin/env python3
"""PAN-OS XML config parser and viewer."""
from __future__ import annotations

import argparse
import os
import stat
import sys
import xml.etree.ElementTree as ET
from xml.etree.ElementTree import Element
from xml.parsers import expat

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich import box

from parsers._devicegroup import DeviceGroupNotFoundError, resolve_device_group
from parsers.addresses import render_addresses, render_address_groups
from parsers.services import render_services, render_service_groups
from parsers.security import render_security_rules
from parsers.nat import render_nat_rules
from parsers.zones import render_zones
from parsers.virtual_wire import render_virtual_wires
from parsers.vlans import render_vlans
from parsers.interfaces import render_interfaces
from parsers.dhcp import render_dhcp_servers
from parsers.routing import render_routing
from parsers.tags import render_tags
from parsers.profiles import render_profiles
from parsers.applications import (
    render_applications, render_application_groups, render_application_filters
)
from parsers.dos import render_dos_rules
from parsers.certificates import render_certificates
from parsers.auth_profiles import render_auth_profiles
from parsers.ssl_profiles import render_ssl_profiles
from parsers.zone_protection import render_zone_protection
from parsers.monitor_profiles import render_monitor_profiles
from parsers.globalprotect import render_gp_gateways, render_gp_portals
from parsers.decryption import render_decryption_rules
from parsers.pbf import render_pbf_rules
from parsers.app_override import render_app_override_rules
from parsers.auth_rules import render_auth_rules
from parsers.qos_rules import render_qos_rules
from parsers.qos_profiles import render_qos_interface_profiles
from parsers.url_categories import render_url_categories
from parsers.server_profiles import render_server_profiles
from parsers.ike import render_ike_gateways, render_ike_crypto, render_ipsec_crypto
from parsers.ipsec import render_ipsec_tunnels
from parsers.bgp import render_bgp_peers
from parsers.ospf import render_ospf_areas
from parsers.redist import render_redist_profiles

SECTIONS = [
    "addresses",
    "address-groups",
    "services",
    "service-groups",
    "security-rules",
    "nat-rules",
    "dos-rules",
    "zones",
    "virtual-wires",
    "vlans",
    "interfaces",
    "dhcp-servers",
    "routing",
    "tags",
    "profiles",
    "applications",
    "app-groups",
    "app-filters",
    "certificates",
    "auth-profiles",
    "ssl-profiles",
    "zone-protection",
    "monitor-profiles",
    "gp-gateways",
    "gp-portals",
    "decryption",
    "pbf",
    "app-override",
    "auth-rules",
    "qos-rules",
    "qos-profiles",
    "url-categories",
    "server-profiles",
    "ike-gateways",
    "ike-crypto",
    "ipsec-crypto",
    "ipsec-tunnels",
    "bgp-peers",
    "ospf-areas",
    "redist-profiles",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="panparser",
        description="Parse and display PAN-OS XML configuration files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"Available sections:\n  " + "\n  ".join(SECTIONS),
    )
    parser.add_argument("config", help="Path to PAN-OS XML config file")
    parser.add_argument(
        "-s", "--section", dest="sections", action="append",
        metavar="SECTION",
        help="Section(s) to display (default: all). May be specified multiple times.",
    )
    parser.add_argument(
        "--vsys", default=None,
        help="Target vsys name (default: vsys1)",
    )
    parser.add_argument(
        "--device-group", metavar="NAME", default=None,
        help="Panorama device group to export/view instead of a vsys "
             "(merges objects and pre/post-rulebase policy from parent "
             "device groups and shared; viewer mode shows objects only). "
             "Cannot be combined with --vsys.",
    )
    parser.add_argument(
        "--no-ancestors", action="store_true",
        help="With --device-group: export only the named group's own objects "
             "and policy (plus shared unless --no-shared), not its parent groups'.",
    )
    parser.add_argument(
        "-g", "--grep",
        metavar="TEXT",
        help="Filter output to rows containing TEXT (case-insensitive)",
    )
    parser.add_argument(
        "--no-shared", action="store_true",
        help="Skip shared-scope objects",
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable color output",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Write structured JSON export to FILE (skips display; use with scm-mcp).",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Overwrite output file if it already exists (used with --output).",
    )
    parser.add_argument(
        "--normalize-names", action="store_true",
        help="With --output: strip trailing underscores from object names and "
             "rewrite references (default: names are preserved exactly).",
    )
    parser.add_argument(
        "--allow-name-collisions", action="store_true",
        help="With --normalize-names: instead of failing when distinct names "
             "would normalize to the same name, keep those names unchanged "
             "and emit a migration warning.",
    )
    args = parser.parse_args()
    if args.device_group is not None and args.vsys is not None:
        parser.error("--device-group and --vsys are mutually exclusive "
                     "(a device group replaces the vsys as the object root).")
    if args.no_ancestors and args.device_group is None:
        parser.error("--no-ancestors requires --device-group.")
    if args.vsys is None:
        args.vsys = "vsys1"
    return args


# Maximum XML config size accepted by load_config (100 MiB). Bounds memory
# and CPU on attacker-supplied or non-regular files (e.g. /dev/zero, FIFOs)
# while accommodating large Panorama 'show config all' exports.
MAX_CONFIG_BYTES = 100 * 1024 * 1024
_XML_READ_CHUNK_BYTES = 64 * 1024


class _ConfigTooLargeError(Exception):
    """Raised when a config file or stream exceeds MAX_CONFIG_BYTES."""


def _parse_xml_hardened(fh, *, max_bytes: int) -> Element:
    """Stream-parse XML from *fh* with DTD/entity expansion disabled and a byte cap.

    Uses stdlib ``xml.parsers.expat`` feeding ``xml.etree.ElementTree.TreeBuilder``
    directly so DTDs, internal/external entity declarations, and notations are
    rejected before any expansion can occur, without external dependencies.
    """
    st = os.fstat(fh.fileno())
    if stat.S_ISREG(st.st_mode) and st.st_size > max_bytes:
        raise _ConfigTooLargeError

    target = ET.TreeBuilder()
    parser = expat.ParserCreate(None, "}")
    parser.buffer_text = True

    def _reject(msg: str):
        def _handler(*_args):
            raise ET.ParseError(msg)
        return _handler

    parser.StartDoctypeDeclHandler = _reject("XML DOCTYPE declarations are not allowed")
    parser.EntityDeclHandler = _reject("XML entity declarations are not allowed")
    parser.UnparsedEntityDeclHandler = _reject("XML unparsed entity declarations are not allowed")
    parser.ExternalEntityRefHandler = _reject("XML external entity references are not allowed")
    parser.NotationDeclHandler = _reject("XML notation declarations are not allowed")

    def _start(tag: str, attrs: dict[str, str]) -> None:
        if "}" in tag:
            tag = "{" + tag
        if attrs and any("}" in k for k in attrs):
            attrs = {("{" + k if "}" in k else k): v for k, v in attrs.items()}
        target.start(tag, attrs)

    def _end(tag: str) -> None:
        if "}" in tag:
            tag = "{" + tag
        target.end(tag)

    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = target.data

    total_read = 0
    try:
        while True:
            remaining = max_bytes - total_read
            chunk = fh.read(min(_XML_READ_CHUNK_BYTES, remaining + 1))
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise _ConfigTooLargeError
            parser.Parse(chunk, False)
        parser.Parse(b"", True)
    except expat.ExpatError as e:
        err = ET.ParseError(e)
        err.code = e.code
        err.position = (e.lineno, e.offset)
        raise err from None

    root = target.close()
    if root is None:
        raise ET.ParseError("no element found")
    return root


def load_config(path: str) -> Element:
    limit = MAX_CONFIG_BYTES
    try:
        with open(path, "rb") as fh:
            return _parse_xml_hardened(fh, max_bytes=limit)
    except FileNotFoundError:
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(1)
    except _ConfigTooLargeError:
        print(
            f"Error: config file exceeds maximum size ({limit} bytes): {path}",
            file=sys.stderr,
        )
        sys.exit(1)
    except OSError as e:
        # Directory, permission denied, etc. — same clean boundary error as
        # a missing file, not a raw traceback (issue #81).
        print(f"Error: cannot read config file: {e}", file=sys.stderr)
        sys.exit(1)
    except ET.ParseError as e:
        print(f"Error: XML parse error: {e}", file=sys.stderr)
        sys.exit(1)


class VsysNotFoundError(Exception):
    """Requested vsys is absent from the config's vsys container.

    Carries the available vsys names so entry points can report them
    instead of silently exporting a different or empty vsys (issue #78).
    """

    def __init__(self, vsys_name: str, available: list[str]):
        self.vsys_name = vsys_name
        self.available = available
        listing = (
            ", ".join(available)
            if available
            else "(none: no vsys entries in this config)"
        )
        super().__init__(
            f"vsys '{vsys_name}' not found; available: {listing}"
        )


def _unwrap_config(root: Element) -> Element:
    # Some API responses wrap the config in <response><result><config>
    if root.tag == "response":
        result = root.find("result")
        if result is not None:
            config = result.find("config")
            if config is not None:
                return config
    return root


def find_roots(root: Element, vsys_name: str, include_shared: bool):
    """Return (vsys_root, shared_root, network_root) from the config root.

    Firewall (vsys) scope only; Panorama device groups are resolved by
    parsers._devicegroup.resolve_device_group (see main()).

    Handles both running-config and 'show config all' formats, as well as
    configs that use a <response> wrapper from the API.

    Raises VsysNotFoundError if a vsys container exists (including an empty
    <vsys/>) but has no entry named vsys_name. An absent vsys container
    yields vsys_root=None.
    """
    root = _unwrap_config(root)

    # Find the device entry — try the standard path first
    device_entry = root.find("devices/entry")
    if device_entry is None:
        # Some minimal exports omit the devices wrapper
        device_entry = root

    vsys_root = None
    vsys_container = device_entry.find("vsys")
    if vsys_container is not None:
        entries = vsys_container.findall("entry")
        vsys_root = next(
            (e for e in entries if e.get("name") == vsys_name),
            None,
        )
        if vsys_root is None:
            available = [e.get("name", "") for e in entries]
            raise VsysNotFoundError(vsys_name, available)

    shared_root = root.find("shared") if include_shared else None
    network_root = device_entry.find("network")

    return vsys_root, shared_root, network_root


def section_header(console: Console, title: str) -> None:
    console.print()
    console.rule(f"[bold]{escape(title)}[/bold]", style="dim cyan")


def _exit_on_broken_pipe() -> None:
    """Exit 0 when the output pipe closes early (issue #81).

    A consumer that stops reading (``| head``, quitting ``less``) is normal
    interaction, not an error. Point stdout at devnull so the interpreter's
    shutdown flush cannot raise BrokenPipeError again, then exit 0 — the
    documented pipe usage must pass under ``set -o pipefail``.
    """
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, sys.stdout.fileno())
    sys.exit(0)


class _ViewerConsole(Console):
    """Console that treats early pipe close as success (issue #81).

    rich >= 13.8 catches BrokenPipeError itself and calls ``on_broken_pipe()``,
    whose default exits 1 — so a ``__main__`` guard alone never sees the error
    on modern rich. Mirror rich's own devnull recipe but exit 0.
    """

    def on_broken_pipe(self) -> None:
        self.quiet = True
        _exit_on_broken_pipe()


def _is_real_dir(path: str) -> bool:
    """Return True if path is an actual directory (not a symlink to one)."""
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def main() -> None:
    args = parse_args()
    if args.normalize_names and not args.output:
        print(
            "Warning: --normalize-names only applies with --output; ignoring.",
            file=sys.stderr,
        )
    if args.allow_name_collisions and not args.normalize_names:
        print(
            "Warning: --allow-name-collisions only applies with --normalize-names; ignoring.",
            file=sys.stderr,
        )

    root = load_config(args.config)
    device_scope = None
    try:
        if args.device_group is not None:
            config = _unwrap_config(root)
            shared = None if args.no_shared else config.find("shared")
            device_scope = resolve_device_group(
                config, args.device_group, shared,
                include_ancestors=not args.no_ancestors,
            )
            vsys_root, shared_root, network_root = device_scope.root, None, None
            for w in device_scope.warnings:
                print(f"Warning: {w}", file=sys.stderr)
        else:
            vsys_root, shared_root, network_root = find_roots(
                root, args.vsys, include_shared=not args.no_shared
            )
    except (VsysNotFoundError, DeviceGroupNotFoundError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    # --output: write JSON export and exit; do not start the display pipeline
    if args.output:
        from export.writer import NameCollisionError, build_export, write_export
        # Overwrite guard applies to existing destinations only. lexists (not
        # exists) so a dangling symlink at the output path still trips the
        # guard instead of passing to write_export (CWE-59). A directory is
        # never overwriteable, so don't advise --force for it — let write_export
        # raise, caught below as a clean boundary error (issue #99).
        if (
            os.path.lexists(args.output)
            and not _is_real_dir(args.output)
            and not args.force
        ):
            print(
                f"Error: '{args.output}' already exists. Use --force to overwrite.",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            data = build_export(
                root, vsys_root, shared_root, network_root,
                source_file=args.config, vsys=args.vsys,
                normalize_names=args.normalize_names,
                device_group=device_scope,
                allow_name_collisions=args.allow_name_collisions,
            )
        except NameCollisionError as e:
            print(f"Error: {e}", file=sys.stderr)
            print(
                "No export written. Rename the colliding objects in the source "
                "config, drop --normalize-names, or pass --allow-name-collisions "
                "to keep the colliding names unchanged.",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            write_export(data, args.output, force=args.force)
        except FileExistsError as e:
            if not args.force and not _is_real_dir(args.output):
                print(
                    f"Error: '{args.output}' already exists. Use --force to overwrite.",
                    file=sys.stderr,
                )
            else:
                print(f"Error: cannot write export file: {e}", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            # Unwritable destination (missing parent dir, directory, permission
            # denied, etc.) — clean one-line boundary error, not a raw traceback,
            # mirroring load_config's input-side handling (issues #81, #99).
            print(f"Error: cannot write export file: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    sections = args.sections or SECTIONS
    unknown = [s for s in sections if s not in SECTIONS]
    if unknown:
        print(f"Unknown section(s): {', '.join(unknown)}", file=sys.stderr)
        print(f"Valid sections: {', '.join(SECTIONS)}", file=sys.stderr)
        sys.exit(1)

    console = _ViewerConsole(highlight=False, no_color=args.no_color)

    is_full_config = root.find("defaults") is not None
    grep = args.grep

    console.print(Panel(
        f"[bold]PAN-OS Config:[/bold] {escape(args.config)}\n"
        + (f"[dim]device group:[/dim] {escape(args.device_group)} "
           f"(viewer: objects only; chain: {escape(' > '.join(device_scope.chain))})  |  "
           if device_scope else (
               f"[dim]vsys:[/dim] {escape(args.vsys)}  |  "
               if vsys_root is not None
               else "[dim]vsys:[/dim] none (no <vsys> container)  |  "
           ))
        + f"[dim]shared:[/dim] {'yes' if (shared_root is not None or (device_scope and not args.no_shared)) else 'no'}  |  "
        f"[dim]format:[/dim] {'full (show config all)' if is_full_config else 'running-config'}"
        + (f"  |  [dim]grep:[/dim] {escape(grep)}" if grep else ""),
        box=box.ROUNDED, style="bold blue",
    ))

    dispatch = {
        "addresses":      lambda: (section_header(console, "Address Objects"),
                                   render_addresses(vsys_root, shared_root, console, grep)),
        "address-groups": lambda: (section_header(console, "Address Groups"),
                                   render_address_groups(vsys_root, shared_root, console, grep)),
        "services":       lambda: (section_header(console, "Service Objects"),
                                   render_services(vsys_root, shared_root, console, grep)),
        "service-groups": lambda: (section_header(console, "Service Groups"),
                                   render_service_groups(vsys_root, shared_root, console, grep)),
        "security-rules": lambda: (section_header(console, "Security Policy"),
                                   render_security_rules(vsys_root, console, grep)),
        "nat-rules":      lambda: (section_header(console, "NAT Policy"),
                                   render_nat_rules(vsys_root, console, grep)),
        "dos-rules":      lambda: (section_header(console, "DoS Protection Rules"),
                                   render_dos_rules(vsys_root, console, grep)),
        "zones":          lambda: (section_header(console, "Security Zones"),
                                   render_zones(vsys_root, console, grep)),
        "virtual-wires":  lambda: (section_header(console, "Virtual Wires"),
                                   render_virtual_wires(network_root, console, grep)),
        "vlans":          lambda: (section_header(console, "VLAN Objects"),
                                   render_vlans(network_root, console, grep)),
        "interfaces":     lambda: (section_header(console, "Interfaces"),
                                   render_interfaces(network_root, console, grep)),
        "dhcp-servers":   lambda: (section_header(console, "DHCP Servers"),
                                   render_dhcp_servers(network_root, console, grep)),
        "routing":        lambda: (section_header(console, "Static Routes"),
                                   render_routing(network_root, console, grep)),
        "tags":           lambda: (section_header(console, "Tags"),
                                   render_tags(vsys_root, shared_root, console, grep)),
        "profiles":       lambda: (section_header(console, "Security Profiles"),
                                   render_profiles(vsys_root, shared_root, console, grep)),
        "applications":   lambda: (section_header(console, "Custom Applications"),
                                   render_applications(vsys_root, shared_root, console, grep)),
        "app-groups":     lambda: (section_header(console, "Application Groups"),
                                   render_application_groups(vsys_root, shared_root, console, grep)),
        "app-filters":    lambda: (section_header(console, "Application Filters"),
                                   render_application_filters(vsys_root, shared_root, console, grep)),
        "certificates":   lambda: (section_header(console, "Certificates"),
                                   render_certificates(shared_root, console, grep)),
        "auth-profiles":  lambda: (section_header(console, "Authentication Profiles"),
                                   render_auth_profiles(vsys_root, shared_root, console, grep)),
        "ssl-profiles":   lambda: (section_header(console, "SSL/TLS Service Profiles"),
                                   render_ssl_profiles(shared_root, console, grep)),
        "zone-protection": lambda: (section_header(console, "Zone Protection Profiles"),
                                    render_zone_protection(network_root, console, grep)),
        "monitor-profiles": lambda: (section_header(console, "Monitor Profiles"),
                                     render_monitor_profiles(network_root, console, grep)),
        "gp-gateways":    lambda: (section_header(console, "GlobalProtect Gateways"),
                                   render_gp_gateways(vsys_root, console, grep)),
        "gp-portals":     lambda: (section_header(console, "GlobalProtect Portals"),
                                   render_gp_portals(vsys_root, console, grep)),
        "decryption":     lambda: (section_header(console, "Decryption Rules"),
                                   render_decryption_rules(vsys_root, console, grep)),
        "pbf":            lambda: (section_header(console, "Policy Based Forwarding Rules"),
                                   render_pbf_rules(vsys_root, console, grep)),
        "app-override":   lambda: (section_header(console, "Application Override Rules"),
                                   render_app_override_rules(vsys_root, console, grep)),
        "auth-rules":     lambda: (section_header(console, "Authentication Rules"),
                                   render_auth_rules(vsys_root, console, grep)),
        "qos-rules":      lambda: (section_header(console, "QoS Rules"),
                                   render_qos_rules(vsys_root, console, grep)),
        "qos-profiles":   lambda: (section_header(console, "QoS Interface Profiles"),
                                   render_qos_interface_profiles(network_root, console, grep)),
        "url-categories": lambda: (section_header(console, "Custom URL Categories"),
                                   render_url_categories(vsys_root, console, grep)),
        "server-profiles": lambda: (section_header(console, "Server Profiles"),
                                    render_server_profiles(vsys_root, shared_root, console, grep)),
        "ike-gateways":   lambda: (section_header(console, "IKE Gateways"),
                                   render_ike_gateways(network_root, console, grep)),
        "ike-crypto":     lambda: (section_header(console, "IKE Crypto Profiles"),
                                   render_ike_crypto(network_root, console, grep)),
        "ipsec-crypto":   lambda: (section_header(console, "IPSec Crypto Profiles"),
                                   render_ipsec_crypto(network_root, console, grep)),
        "ipsec-tunnels":  lambda: (section_header(console, "IPSec Tunnels"),
                                   render_ipsec_tunnels(network_root, console, grep)),
        "bgp-peers":      lambda: (section_header(console, "BGP Peers"),
                                   render_bgp_peers(network_root, console, grep)),
        "ospf-areas":     lambda: (section_header(console, "OSPF Areas"),
                                   render_ospf_areas(network_root, console, grep)),
        "redist-profiles": lambda: (section_header(console, "Redistribution Profiles"),
                                    render_redist_profiles(network_root, console, grep)),
    }

    for section in sections:
        dispatch[section]()

    console.print()


if __name__ == "__main__":
    try:
        main()
        # Flush inside the guard: piped stdout is block-buffered, so a late
        # EPIPE can surface here rather than during rendering.
        sys.stdout.flush()
    except BrokenPipeError:
        # rich < 13.8 (requirements floor is 13.0.0) lets BrokenPipeError
        # propagate instead of calling Console.on_broken_pipe().
        _exit_on_broken_pipe()
