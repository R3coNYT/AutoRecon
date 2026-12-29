"""Shows a report in the terminal: the hosts, what to fix first and the checks that did not run."""
import json
from pathlib import Path

from rich.markup import escape
from rich.table import Table

from core.findings import collect, date_text, merged_checks

COLORS = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "cyan",
          "HIGH": "bold red", "MEDIUM": "yellow", "LOW": "green", "POTENTIAL": "magenta"}
MAX_FINDINGS = 20


def _colored(name: str) -> str:
    return f"[{COLORS.get(name, 'white')}]{escape(name.capitalize())}[/]"


def print_summary(file: Path, console) -> bool:
    """False when the report cannot be read. What a scanned site wrote is escaped: it is never markup."""
    try:
        report = json.loads(file.read_text(encoding="utf-8"))
        hosts = {name: host for name, host in report["subdomains"].items() if isinstance(host, dict)}
        found = [(name, finding) for name, host in hosts.items() for finding in collect(host)]
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return False
    console.print(f"\n[bold]{escape(str(report.get('input_target', '')))}[/bold]  "
                  f"[dim]{escape(date_text(report.get('generated_at')))}[/dim]")
    if report.get("partial"):
        console.print("[yellow]This scan did not finish: only the hosts below were analysed.[/yellow]")

    table = Table("Host", "Risk")
    table.add_column("Open ports", overflow="fold")
    table.add_column("Findings", justify="right")
    for name, host in hosts.items():
        risk = host.get("risk") or {}
        ports = (host.get("nmap_structured") or {}).get("open_ports") or []
        table.add_row(escape(name), f"{_colored(risk['level'])} {risk.get('score', '')}" if risk.get("level") else "",
                      ", ".join(str(port.get("port")) for port in ports) or "none",
                      str(sum(owner == name for owner, _ in found)))
    console.print(table)

    order = list(COLORS)
    first = sorted((item for item in found if item[1]["severity"] != "info"),
                   key=lambda item: order.index(item[1]["severity"]) if item[1]["severity"] in order else len(order))
    if first:
        console.print("\n[bold]To fix first[/bold]")
        table = Table("Severity", "Finding", "Where")
        for name, finding in first[:MAX_FINDINGS]:
            table.add_row(_colored(finding["severity"]),
                          escape(finding["title"]) + ("" if finding["confirmed"] else " [dim](to confirm)[/dim]"),
                          escape(finding["where"] or name))
        console.print(table)
        if len(first) > MAX_FINDINGS:
            console.print(f"[dim]{len(first) - MAX_FINDINGS} more in the PDF and JSON reports.[/dim]")
    else:
        console.print("\n[green]No finding above the information level.[/green]")

    problems = list(dict.fromkeys(
        f"{check['name']}: {check.get('reason') or check['state']}"
        for host in hosts.values() for check in merged_checks(host) if check["state"] != "done"))
    if problems:
        console.print("\n[bold]Checks that did not run completely[/bold]")
        for problem in problems:
            console.print(f"  [yellow]•[/yellow] {escape(problem)}")
    return True
