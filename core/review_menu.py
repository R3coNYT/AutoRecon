"""Terminal menus about the scans of a target: decide about each finding, compare two scans, read previous ones."""
import questionary
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from core import history, review
from core.findings import date_text
from core.report_text import _colored, print_changes, print_summary

console = Console()
BACK = "⬅ Back"


def _pause():
    questionary.press_any_key_to_continue().ask()


def review_findings(folder):
    """Show each finding with how to fix it, and keep what is decided for the next scans."""
    changed, last = False, None
    while True:
        known = review.examine(folder)
        if known["error"] or known["problem"]:
            console.print(f"[red]{escape(known['error'] or known['problem'])}[/red]")
            _pause()
            break
        findings = sorted(known["findings"], key=lambda f: f["state"] in review.SET_ASIDE)
        if not findings:
            console.print("[green]This scan found nothing to report.[/green]")
            _pause()
            break
        choices = [questionary.Choice(_line(f), f["key"]) for f in findings]
        last = questionary.select("Findings:", choices=[*choices, questionary.Choice(BACK, "back")], pointer="➤",
                                  default=last if last in [f["key"] for f in findings] else None).ask()
        if last in (None, "back"):
            break
        changed |= _one(folder, next(f for f in findings if f["key"] == last), known)
    if changed and (folder / "report.pdf").exists():
        try:
            review.refresh_pdf(folder)
        except ValueError as e:
            console.print(f"[yellow]The PDF report does not have these decisions yet. {escape(str(e))}[/yellow]")
            _pause()


def _line(f) -> str:
    state = f" [{review.STATES[f['state']]}]" if f["state"] else ""
    return f"{f['severity'].capitalize():<9}{f['title']} - {f['where'] or f['host']}{state}"[:150]


def _one(folder, f, known) -> bool:
    """Details of a finding, then the decision. Returns whether something was saved."""
    help_, words = known["advice"][f["category"]], known["labels"]
    console.print(f"\n{_colored(f['severity'])}  [bold]{escape(f['title'])}[/bold]")
    console.print(f"[dim]{escape(f['category'])}, {escape(f['host'])}[/dim]")
    for text in (f["where"], f["evidence"], *f["links"]):
        if text:
            console.print(escape(text))
    console.print(f"\n{escape(help_['meaning'])}")
    console.print(f"\n[bold]{words['fix']}[/bold]")
    for number, step in enumerate(help_["steps"] + ([f["fix"]] if f["fix"] else []), 1):
        console.print(f"  {number}. {escape(step)}")
    if help_["example"]:
        console.print(f"\n[dim]{help_['example']['for']}[/dim]\n[cyan]{escape(help_['example']['code'])}[/cyan]")
    console.print(f"\n[bold]{words['check']}[/bold]\n{escape(help_['check'])}\n")
    if f.get("cves"):
        table = Table("CVE", "CVSS", "Attack risk", "Summary")
        for cve in f["cves"][:10]:
            chance = "" if cve["epss"] is None else f"{cve['epss']:.0%}" if cve["epss"] >= 0.01 else "under 1%"
            table.add_row(escape(cve["id"]), str(cve["score"] or ""), "[red]Used in real attacks[/red]" if cve["exploited"] else chance,
                          escape(cve["summary"][:160]))
        console.print(table)
    if f["reopened"]:
        console.print(f"[yellow]It was set to “{review.STATES[f['reopened']]}”, but it has become more serious since.[/yellow]")
    if f["note"]:
        console.print(f"[bold]Note:[/bold] {escape(f['note'])}")

    choices = [questionary.Choice(name, state) for state, name in review.STATES.items() if state != f["state"]]
    if f["state"]:
        choices.append(questionary.Choice("To review again", ""))
    choices += [questionary.Choice("Change the note" if f["note"] else "Write a note", "note"), questionary.Choice(BACK, "back")]
    choice = questionary.select(f"Decision ({review.STATES.get(f['state'], 'to review')}):", choices=choices, pointer="➤").ask()
    if choice in (None, "back"):
        return False
    state, note = (f["state"] if choice == "note" else choice), f["note"]
    if choice in ("note", *review.SET_ASIDE):
        note = questionary.text("Note (why, who, until when):", default=note).ask()
        if note is None:
            return False
    try:
        review.decide(folder, f["key"], state, note)
    except (OSError, ValueError) as e:
        console.print(f"[red]{escape(str(e))}[/red]")
        _pause()
        return False
    return True


def _pick(question, scans):
    return questionary.select(question, choices=[
        *(questionary.Choice(date_text(scan["date"]) + (" (AI)" if scan["ai"] else "") + (" (stopped)" if scan["partial"] else ""), scan["id"])
          for scan in scans), questionary.Choice(BACK, "back")], pointer="➤").ask()


def compare_scans(folder):
    scans = history.previous(folder)
    known = review.examine(folder)
    chosen = _pick("Compare the last scan with:", [scan for scan in scans if scan["id"] in known["comparable"]])
    if chosen in (None, "back"):
        return
    known = review.examine(folder, against=chosen)
    changes = known["changes"]
    print_changes(changes, console)
    new = [f for f in known["findings"] if f["key"] in changes["new"]]
    for title, items, reason in (("New", new, lambda f: changes["new"][f["key"]]), ("No longer found", changes["gone"], lambda f: None),
                                 ("Not checked again", changes["unchecked"], lambda f: f["reason"])):
        if items:
            console.print(f"\n[bold]{title}[/bold]")
            table = Table("Severity", "Finding", "Where", "About")
            for f in items:
                table.add_row(_colored(f["severity"]), escape(f["title"]), escape(f["where"] or f["host"]), escape(reason(f) or ""))
            console.print(table)
    _pause()


def previous_scans(folder):
    while True:
        scans = history.previous(folder)
        chosen = _pick("Previous scans:", scans)
        if chosen in (None, "back"):
            return
        if not print_summary(folder / "report.json", console, chosen):
            error = next(scan["error"] for scan in scans if scan["id"] == chosen)
            console.print(f"[yellow]{escape(error or 'This report cannot be read.')}[/yellow]")
        console.print(f"[dim]All its files: {escape(str(folder / history.ARCHIVES / chosen))}[/dim]")
        _pause()
