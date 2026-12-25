# panparser

A PAN-OS XML configuration parser with two modes:

- **Viewer** — CLI and interactive TUI for reading and exploring any PAN-OS config export
- **Exporter** — structured JSON export for driving automated PAN-OS → SCM migrations via [scm-mcp](https://github.com/ReverseThrottle/scm-mcp)

---

## Requirements

- Python 3.10+

```bash
git clone https://github.com/ReverseThrottle/panparser.git
cd panparser
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Getting a Config Export from PAN-OS

**From the CLI:**
```bash
show config running    # compact — excludes defaults
show config all        # full — includes all inherited values
```

**From the GUI:** Device → Setup → Operations → Export Named Configuration Snapshot

Save the output as an XML file and pass it to panparser.

---

## Viewer Mode

### CLI

```bash
python3 -m panparser <config.xml> [options]

# Show all sections
python3 -m panparser running-config.xml

# Specific section(s)
python3 -m panparser running-config.xml -s security-rules
python3 -m panparser running-config.xml -s security-rules -s nat-rules

# Filter rows (case-insensitive substring match)
python3 -m panparser running-config.xml -s security-rules -g deny

# Target a different vsys; skip shared objects
python3 -m panparser running-config.xml --vsys vsys2 --no-shared

# No color (for piping)
python3 -m panparser running-config.xml --no-color | less
```

**Available sections:**
`addresses`, `address-groups`, `services`, `service-groups`, `security-rules`, `nat-rules`,
`dos-rules`, `zones`, `virtual-wires`, `vlans`, `interfaces`, `dhcp-servers`, `routing`,
`tags`, `profiles`, `applications`, `app-groups`, `app-filters`, `certificates`,
`auth-profiles`, `ssl-profiles`, `zone-protection`, `monitor-profiles`, `gp-gateways`,
`gp-portals`, `decryption`, `pbf`, `app-override`, `auth-rules`, `qos-rules`, `qos-profiles`,
`url-categories`, `server-profiles`, `ike-gateways`, `ike-crypto`, `ipsec-crypto`,
`ipsec-tunnels`, `bgp-peers`, `ospf-areas`, `redist-profiles`

### TUI

The TUI is a separate entry point from the CLI. It accepts only `--vsys` and
`--no-shared` — the CLI flags (`-s`, `-g`, `--no-color`, `--output`) do not apply.

```bash
python3 -m tui <config.xml> [--vsys VSYS] [--no-shared]

python3 -m tui running-config.xml
python3 -m tui running-config.xml --vsys vsys2
python3 -m tui running-config.xml --no-shared
```

| Key | Action |
|-----|--------|
| `/` | Focus filter bar |
| `r` | Clear filter |
| `Esc` | Return focus to table |
| `↑` / `↓` | Navigate rows |
| `Tab` / click | Switch sections |
| `q` | Quit |

### What the viewer covers

All 40 CLI sections (`-s` values). The TUI exposes 36 of them as tabs; CLI-only sections are marked —.

| Section (`-s`) | CLI | TUI |
|----------------|:---:|:---:|
| `addresses` | ✓ | ✓ |
| `address-groups` | ✓ | ✓ |
| `services` | ✓ | ✓ |
| `service-groups` | ✓ | ✓ |
| `security-rules` | ✓ | ✓ |
| `nat-rules` | ✓ | ✓ |
| `dos-rules` | ✓ | ✓ |
| `zones` | ✓ | ✓ |
| `virtual-wires` | ✓ | — |
| `vlans` | ✓ | ✓ |
| `interfaces` | ✓ | ✓ |
| `dhcp-servers` | ✓ | — |
| `routing` (static routes, per virtual router) | ✓ | ✓ |
| `tags` | ✓ | ✓ |
| `profiles` (security profiles) | ✓ | ✓ |
| `applications` (custom applications) | ✓ | ✓ |
| `app-groups` | ✓ | ✓ |
| `app-filters` | ✓ | ✓ |
| `certificates` | ✓ | ✓ |
| `auth-profiles` | ✓ | ✓ |
| `ssl-profiles` | ✓ | ✓ |
| `zone-protection` | ✓ | ✓ |
| `monitor-profiles` | ✓ | — |
| `gp-gateways` | ✓ | ✓ |
| `gp-portals` | ✓ | ✓ |
| `decryption` | ✓ | ✓ |
| `pbf` | ✓ | ✓ |
| `app-override` | ✓ | ✓ |
| `auth-rules` | ✓ | ✓ |
| `qos-rules` | ✓ | ✓ |
| `qos-profiles` | ✓ | — |
| `url-categories` | ✓ | ✓ |
| `server-profiles` | ✓ | ✓ |
| `ike-gateways` | ✓ | ✓ |
| `ike-crypto` | ✓ | ✓ |
| `ipsec-crypto` | ✓ | ✓ |
| `ipsec-tunnels` | ✓ | ✓ |
| `bgp-peers` | ✓ | ✓ |
| `ospf-areas` | ✓ | ✓ |
| `redist-profiles` | ✓ | ✓ |

---

## Exporter Mode

Produces a structured JSON file shaped to match the scm-mcp migration pipeline. All objects are
extracted in a dependency-aware structure — scm-mcp reads the file and pushes everything into SCM
in the correct order.

```bash
python3 -m panparser <config.xml> --output <export.json>

# Force overwrite an existing file
python3 -m panparser running-config.xml --output ~/exports/fw1.json --force

# Target a non-default vsys
python3 -m panparser running-config.xml --output ~/exports/fw1.json --vsys vsys2

# Strip trailing underscores from object names (opt-in)
python3 -m panparser running-config.xml --output ~/exports/fw1.json --normalize-names

# Panorama: export a device group's objects (see "Device-group export" below)
python3 -m panparser panorama.xml --output ~/exports/dg.json --device-group Fairbanks
```

### Device-group export (Panorama)

`--device-group NAME` uses a Panorama device group as the object root in place of a vsys
(also works with the viewer CLI). It is **objects only**:

- Exported: tags, addresses, address groups, services, service groups, application groups,
  profile groups, security profiles (including DoS protection profiles), log forwarding
  profiles, custom applications/filters, URL categories, schedules and EDLs defined in the device group, its ancestors, and `<shared>` (`--no-shared` skips shared).
- Hierarchy is honored via `parent-dg` (inline or under `<readonly>`): nearest group wins, then
  ancestors, then shared; a name defined at several levels appears once. An unknown or cyclic
  parent is not fatal; it stops the chain and adds a `migration_warnings` entry.
- `--no-ancestors` exports only the named group's own objects (plus shared unless `--no-shared`);
  a WARN `migration_warnings` entry counts address-group, service-group and profile-group
  references that no longer resolve within that scope.
- Other containers present in the group (e.g. `dynamic-user-group`, `region`) are not exported;
  an INFO `migration_warnings` entry lists them.
- If inline `parent-dg` and `<readonly>` disagree, `<readonly>` wins and a warning is added.
- Not exported (keys still present, empty): policy rules (`pre-rulebase`/`post-rulebase`), zones,
  network, device setup, HA, certificates, GlobalProtect. An INFO `migration_warnings` entry says so.
- `meta.device_group` / `meta.device_group_chain` record the scope; `meta.vsys` is `null`.
- Mutually exclusive with `--vsys` (argparse error, exit 2). An unknown group is an error listing the
  available device-group names. The TUI does not support device groups.

**Object names are preserved exactly as they appear in the source config**, including trailing
underscores (SCM accepts them; in many configs `foo` and `foo_` are deliberately distinct objects).
In the default mode names like `foo` and `foo_` stay distinct: nothing is renamed and no rename
warnings are emitted.
Pass `--normalize-names` only if your tenant or workflow wants trailing underscores stripped: every
named object is renamed `foo_` -> `foo`, references are rewritten export-wide, and a rename is
skipped (with a `migration_warnings` entry) when the stripped name already exists or would be
ambiguous.

By default `--normalize-names` **fails** if two or more distinct names would normalize to the same
name (e.g. address `Foo_` and address group `Foo`, which share one SCM namespace, or `foo_` and
`foo__`): every colliding group is listed with its source names and collections on stderr, the
exit code is 1, and no file is written. Pass `--allow-name-collisions` to instead keep the
colliding names unchanged and record a `migration_warnings` entry. Collisions are detected on
names export-wide, so a rule named `x_` and an address named `x` also count. A name that
normalizes to empty (e.g. `_`) also aborts the export.

**Breaking change:** scripts that already run `--normalize-names` and previously tolerated
colliding names now exit 1 with no output file; add `--allow-name-collisions` to restore the old
keep-and-warn behavior.

The exporter prints a summary to stderr on completion:

```
Exported to ~/exports/fw1.json  [fw1  PAN-OS 10.2.0]
  network : 5 virtual_router(s)  5 ike_crypto  6 ipsec_crypto  2 ike_gw  1 ipsec_tunnel ...
  objects : 62 tags  755 addresses  143 addr_groups  ...
  profiles: 0 anti_spyware  ...  1 dos_prot  2 dos_rules
  30 migration warning(s) — review 'migration_warnings' in the output
```

### Export JSON structure

```
{
  "meta": { schema_version ("1.2"), source_file, exported_at, hostname, sw_version, vsys },
  "objects": {
    "tags", "addresses", "address_groups", "profile_groups",
    "services", "service_groups", "application_groups", "url_categories",
    "custom_applications", "application_filters", "schedules", "edls",
    "log_forwarding_profiles", "syslog_server_profiles", "http_server_profiles",
    "snmp_v2c_server_profiles", "snmp_v3_server_profiles", "email_server_profiles",
    "authentication_profiles", "radius_server_profiles", "ldap_server_profiles",
    "kerberos_server_profiles", "saml_server_profiles", "tacacs_server_profiles",
    "certificates", "gp_portals", "gp_gateways", "ssl_profiles"
  },
  "policy": {
    "security_rules", "nat_rules", "decryption_rules",
    "authentication_rules", "pbf_rules", "qos_rules", "dos_protection_rules"
  },
  "zones": [ ... ],
  "security_profiles": {
    "anti_spyware", "wildfire_antivirus", "vulnerability_protection",
    "url_access", "decryption", "dns_security", "file_blocking",
    "zone_protection", "dos_protection"
  },
  "network": {
    "virtual_routers": [ ... ],   // includes BGP, OSPF, static routes, redistribution
    "ike_crypto_profiles", "gp_app_crypto_profiles", "ipsec_crypto_profiles",
    "ike_gateways", "ipsec_tunnels",
    "lldp_profiles", "virtual_wires", "vlans", "qos_profiles", "dhcp_servers",
    "interface_management_profiles", "monitor_profiles",
    "interfaces": {
      loopback, tunnel, vlan,
      ethernet, ethernet_subinterfaces,
      aggregate, aggregate_subinterfaces,
      ethernet_layer2_subinterfaces, aggregate_layer2_subinterfaces
    }
  },
  "migration_warnings": [ { severity, object_path, message } ],

  // Conditional top-level keys — emitted only when configured in the source XML:
  "device_setup": { management_interface, service_settings, service_routes },
  "high_availability": { ... },   // HA pairing visibility; no SCM push path
  "shared": { botnet_report }
}
```

### Using the export with scm-mcp

In Claude Code with scm-mcp connected:

```
Migrate the panparser export at ~/exports/fw1.json into the Production folder.
Do a dry run first so I can review what will be created.
```

Or call the tool directly:

```
scm_migrate_panparser_export(
    export_path="~/exports/fw1.json",
    folder="Production",
    dry_run=True
)
```

---

## Known Limitations

These limitations are inherent to the PAN-OS → SCM migration path.

### IKE Gateway Pre-Shared Keys

PAN-OS encrypts PSKs in the XML config — they cannot be recovered. Every IKE gateway using
pre-shared key authentication is exported with the placeholder `MIGRATION-PLACEHOLDER-PSK`.
The gateway pushes successfully but the tunnel will not come up until the real PSK is set manually
in SCM after migration.

Gateways using certificate authentication are exported with SCM certificate authentication:
`authentication.certificate.local_certificate.certificate` carries the local certificate name
from `<local-certificate>` (plus `certificate_profile` when `<certificate-profile>` is
configured). The certificate object itself is exported under `objects.certificates`, but
scm-mcp does not push certificates — import the referenced certificate into SCM before pushing
the gateway. The export emits a migration warning naming each certificate-authenticated gateway
and the certificate it references.

### DoS Profile Flood Rates for Disabled Protocols

SCM enforces rate constraints (`alarm-rate` / `activate-rate` / `maximal-rate`) on flood
protocol entries even when `enable: false`. Protocols with `enable: false` are reduced to
`{"enable": false}` before pushing — their rate settings are not migrated. If a disabled
protocol had non-default rates configured, those will need to be set manually once
re-enabled in SCM.

### Email Server Profiles

PAN-OS encrypts SMTP auth passwords in the XML config — they cannot be recovered. Email
server profiles are exported with the placeholder `MIGRATION-PLACEHOLDER-SECRET` replacing
any encrypted SMTP auth password. pan-scm-sdk 0.14.0 has no EmailServerProfile model to push
them into — the export emits a runtime migration warning when email server profiles are
present, and the profiles must be recreated manually in SCM after migration if needed.

### IPv6 BGP Redistribution Profiles

PAN-OS `<redist-profile-ipv6>` entries are exported under `bgp.redist_profiles_ipv6` on each
virtual router for reference only; IPv4 profiles stay in `bgp.redist_profiles`. pan-scm-sdk
0.14.0 models `BgpRedistributionProfile` with an IPv4 container only, so the export emits a
runtime migration warning naming the IPv6 redist rules that depend on these profiles, and the
profiles must be recreated manually in SCM after migration.

---

## Development / Running the tests

The test suite runs on `pytest`, which is deliberately not in `requirements.txt`
(runtime dependencies only). To reproduce CI locally — same installs, same
command as `.github/workflows/tests.yml`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install pytest pan-scm-sdk==0.14.0
python -m pytest tests/ -rs
```

- The `pan-scm-sdk` pin must track `.github/workflows/tests.yml` — a regression
  test (`tests/test_readme_install.py`) fails if the two drift apart.
- Without `pan-scm-sdk` installed, the 7 SDK contract tests **skip** instead of
  running; `-rs` makes those skips visible in the summary.
- CI runs the suite on Python 3.10, 3.11, 3.12, 3.13 and 3.14, guarding the
  "Python 3.10+" claim above.
- A dedicated `floors` CI job installs the exact declared dependency minimums
  from `requirements.txt` (textual 0.80.0 + rich 13.3.3) on Python 3.10 and
  runs the suite, guarding the package support floor (#101).

---

## Project Layout

```
panparser/
├── .github/
│   └── workflows/
│       └── tests.yml     # CI: test matrix (Python 3.10–3.14) + dependency floors
├── panparser.py          # CLI entry point — viewer + exporter modes
├── tui.py                # Interactive TUI (Textual)
├── requirements.txt      # Runtime dependencies (rich, textual)
├── export/
│   ├── __init__.py
│   ├── objects.py        # All per-section export functions
│   └── writer.py         # Assembles full export dict, writes JSON, prints summary
├── parsers/
│   ├── __init__.py
│   ├── _data.py          # Pure data extraction (getters) for the TUI
│   ├── _helpers.py       # Shared XML utilities (get_members, iter_entries, etc.)
│   ├── _devicegroup.py   # Panorama device-group scope resolution (--device-group)
│   ├── addresses.py
│   ├── app_override.py
│   ├── applications.py
│   ├── auth_profiles.py
│   ├── auth_rules.py
│   ├── bgp.py
│   ├── certificates.py
│   ├── decryption.py
│   ├── dhcp.py
│   ├── dos.py
│   ├── globalprotect.py
│   ├── ike.py
│   ├── interfaces.py
│   ├── ipsec.py
│   ├── monitor_profiles.py
│   ├── nat.py
│   ├── ospf.py
│   ├── pbf.py
│   ├── profiles.py
│   ├── qos_profiles.py
│   ├── qos_rules.py
│   ├── redist.py
│   ├── routing.py
│   ├── security.py
│   ├── server_profiles.py
│   ├── services.py
│   ├── ssl_profiles.py
│   ├── tags.py
│   ├── url_categories.py
│   ├── virtual_wire.py
│   ├── vlans.py
│   ├── zone_protection.py
│   └── zones.py
├── tests/                # pytest regression suite
├── .gitignore
├── LICENSE               # MIT + NO CLAUDE License (MITNC-1.0)
└── README.md
```

---

## Notes

- The viewer is **read-only** — it never connects to a firewall or modifies any files.
- Tested against PAN-OS 10.x and 11.x config exports.
- Multi-vsys firewalls: use `--vsys` to target a specific vsys (default: `vsys1`). An unknown vsys name is an error listing the available vsys names — it never silently falls back to another vsys.
- Both vsys-scoped and `<shared>`-scoped objects are parsed by default (`--no-shared` to skip shared).

---

## License

Released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) — SPDX identifier
`LicenseRef-MITNC-1.0`. See [LICENSE](LICENSE) for the full terms.
