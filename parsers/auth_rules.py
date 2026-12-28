from __future__ import annotations
from xml.etree.ElementTree import Element
from rich.markup import escape
from rich.table import Table
from rich import box
from ._helpers import grep_row, get_members, fmt_any, fmt_members, find_first


def render_auth_rules(vsys_root: Element | None, console, grep=None) -> None:
    table = Table(title="Authentication Rules", box=box.ROUNDED, show_lines=True,
                  header_style="bold cyan")
    table.add_column("#", style="dim", justify="right", width=4)
    table.add_column("Name", style="bold", min_width=18)
    table.add_column("From Zone", min_width=10)
    table.add_column("To Zone", min_width=10)
    table.add_column("Src Address", min_width=12)
    table.add_column("Dst Address", min_width=12)
    table.add_column("Src User", min_width=12)
    table.add_column("Service", min_width=10)
    table.add_column("Auth Enforcement", min_width=18)
    table.add_column("Log Setting", min_width=12)

    if vsys_root is None:
        console.print("[dim]No vsys configuration found.[/dim]")
        return

    container = find_first(vsys_root, "rulebase/authentication/rules", "authentication/rules")
    if container is None:
        console.print("[dim]No authentication rules found.[/dim]")
        return

    added = 0
    for i, rule in enumerate(container.findall("entry"), 1):
        name = rule.get("name", "")
        disabled = rule.findtext("disabled") == "yes"
        from_zone = fmt_members(get_members(rule, "from/member"))
        to_zone = fmt_members(get_members(rule, "to/member"))
        src_addr = fmt_members(get_members(rule, "source/member"))
        dst_addr = fmt_members(get_members(rule, "destination/member"))
        src_user = fmt_members(get_members(rule, "source-user/member"))
        service = fmt_members(get_members(rule, "service/member"))
        auth_enforcement = rule.findtext("authentication-enforcement") or ""
        log_setting = rule.findtext("log-setting") or ""

        if not grep_row(grep, name, from_zone, to_zone, src_addr, dst_addr,
                        src_user, service, auth_enforcement, log_setting):
            continue

        name_str = (
            f"[dim italic]{escape(name)} (disabled)[/dim italic]"
            if disabled else escape(name)
        )
        table.add_row(str(i), name_str, fmt_any(from_zone), fmt_any(to_zone),
                      fmt_any(src_addr), fmt_any(dst_addr), fmt_any(src_user),
                      fmt_any(service), escape(auth_enforcement), escape(log_setting))
        added += 1

    if added:
        console.print(table)
    else:
        console.print("[dim]No authentication rules found.[/dim]")
