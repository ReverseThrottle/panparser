from __future__ import annotations
from xml.etree.ElementTree import Element
from rich.markup import escape
from rich.table import Table
from rich import box
from ._data import get_redist_profiles_with_family
from ._helpers import grep_row


def render_redist_profiles(network_root: Element | None, console, grep=None) -> None:
    table = Table(title="Redistribution Profiles", box=box.ROUNDED, show_lines=True,
                  header_style="bold cyan")
    table.add_column("VR", min_width=12)
    table.add_column("Name", style="bold", min_width=20)
    table.add_column("Family", min_width=6)
    table.add_column("Action", min_width=12)
    table.add_column("Filter Type", min_width=12)
    table.add_column("Filter Value", min_width=16)

    if network_root is None:
        console.print("[dim]No network configuration found.[/dim]")
        return

    added = 0
    for vr_name, name, action, filter_type, filter_value, family in \
            get_redist_profiles_with_family(network_root):
        if not grep_row(grep, vr_name, name, action, filter_type, filter_value, family):
            continue
        table.add_row(escape(vr_name), escape(name), escape(family),
                      escape(action), escape(filter_type), escape(filter_value))
        added += 1

    if added:
        console.print(table)
    else:
        console.print("[dim]No redistribution profiles found.[/dim]")
