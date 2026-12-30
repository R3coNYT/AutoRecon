"""Shows a report in the terminal: the hosts, what to fix first, what changed and the checks that did not run."""
from pathlib import Path

from rich.markup import escape
from rich.table import Table

from core import history, review
from core.findings import date_text, merged_checks

COLORS = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "cyan",
          "HIGH": "bold red", "MEDIUM": "yellow", "LOW": "green", "POTENTIAL": "magenta"}
MAX_FINDINGS = 20


def _colored(name: str) -> str:
    return f"[{COLORS.get(name, 'white')}]{escape(name.capitalize())}[/]"


def print_changes(changes: dict, console):
    """What is different from another scan of the target."""
    console.print(f"\n[bold]Since the scan of {escape(date_text(changes['date']))}[/bold]")
    counts = [(len(changes["new"]), "new", "red"), (changes["known"], "still there", "yellow"),
              (len(changes["gone"]), "no longer found", "green"), (len(changes["unchecked"]), "not checked again", "cyan")]
    console.print("  " + ", ".join(f"[{color if count else 'dim'}]{count} {name}[/]" for count, name, color in counts))


def print_summary(file: Path, console, version: str = None) -> bool:
    """False when the report cannot be read. What a scanned site wrote is escaped: it is never markup."""
    try:
        report, known = history.read(file.parent, version), review.examine(file.parent, version)
        hosts = {name: host for name, host in report["subdomains"].items() if isinstance(host, dict)}
        found = [(f["host"], f) for f in known["findings"] if f["state"] not in review.SET_ASIDE]
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return False
    console.print(f"\n[bold]{escape(str(report.get('input_target', '')))}[/bold]  "
                  f"[dim]{escape(date_text(report.get('generated_at')))}[/dim]")
    if report.get("partial"):
        console.print("[yellow]This scan did not finish: only the hosts below were analysed.[/yellow]")

    if known["problem"]:
        console.print(f"[yellow]{escape(known['problem'])}[/yellow]")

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
                          escape(finding["title"]) + ("" if finding["confirmed"] or finding["state"] == "confirmed" else " [dim](to confirm)[/dim]"),
                          escape(finding["where"] or name))
        console.print(table)
        if len(first) > MAX_FINDINGS:
            console.print(f"[dim]{len(first) - MAX_FINDINGS} more in the PDF and JSON reports.[/dim]")
    else:
        console.print("\n[green]No finding above the information level.[/green]")

    aside = len(known["findings"]) - len(found)
    if aside:
        console.print(f"[dim]{aside} set aside by hand and not counted.[/dim]")
    if known["changes"]:
        print_changes(known["changes"], console)

    problems = list(dict.fromkeys(
        f"{check['name']}: {check.get('reason') or check['state']}"
        for host in hosts.values() for check in merged_checks(host) if check["state"] != "done"))
    if problems:
        console.print("\n[bold]Checks that did not run completely[/bold]")
        for problem in problems:
            console.print(f"  [yellow]•[/yellow] {escape(problem)}")
    return True
