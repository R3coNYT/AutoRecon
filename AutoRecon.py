import os
import sys
import shutil
import signal
import subprocess
import tempfile
import questionary
import logging
from pathlib import Path
from rich.console import Console
from rich.markup import escape
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from core.banner import print_banner
from core.plugin_loader import load_plugins
from core.result_browser import browse_results
from core.client_folder_select import select_or_create_client_folder
from core.engine import EngineBusy, engine_version, scan_lock
from core.report_text import print_summary
from core.scan_prep import check_target, interrupted, prepare_output_dir, safe_name
from core.stop import CTRL_C
from core import ai_providers
from core import app_jobs
from core import checks
from core import scope as scopes
from core import settings
from core import tools
from core.app_bridge import add_python_tools
from core.settings import ensure_env_file, nmap_env, set_env_values
from core.nmap_scan import resolve_nmap_mode_from_env, split_custom_args

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
RESULTS_DIR.mkdir(exist_ok=True)

sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")

os.environ["PYTHONIOENCODING"] = "utf-8"

log = logging.getLogger("recon-audit")
console = Console()

# =========================
# HEADER STYLE METASPLOIT
# =========================
def draw_header():
    console.clear()
    print_banner()
    console.rule("[bold red]AutoRecon Console[/bold red]")


# =========================
# LOADING ANIMATION
# =========================
def loading(message="Launching..."):
    with Progress(
        SpinnerColumn(style="bold red"),
        TextColumn("[bold white]{task.description}"),
        transient=True,
        console=console
    ) as progress:
        progress.add_task(description=message, total=None)
        import time
        time.sleep(1)

# =========================
# CHECK DEPENDENCIES
# =========================
def check_dependencies():
    import shutil

    tools = ["nmap", "masscan", "httpx", "nuclei"]

    for t in tools:
        if shutil.which(t):
            print(f"[✓] {t} detected")
        else:
            print(f"[✗] {t} not found")

# =========================
# MAIN MENU
# =========================
def main_menu():
    while True:
        draw_header()

        choice = questionary.select(
            "Select an option:",
            choices=[
                "Recon on a target",
                "Recon Results",
                "Plugins",
                "Tools",
                "Config",
                "Exit"
            ],
            pointer="➤"
        ).ask()

        if choice == "Recon on a target":
            handle_recon()

        elif choice == "Recon Results":
            browse_results()

        elif choice == "Plugins":
            handle_plugins()

        elif choice == "Tools":
            handle_tools()

        elif choice == "Config":
            handle_config()

        elif choice == "Exit":
            console.print("\n[bold red]Exiting...[/bold red]")
            sys.exit()


# =========================
# RECON HANDLER
# =========================
def handle_recon():
    results_base = RESULTS_DIR
    client_folder = select_or_create_client_folder(results_base)
    if not client_folder:
        return

    existing_targets = []
    if client_folder.exists():
        for item in sorted(client_folder.iterdir(), key=lambda p: p.name.lower()):
            if item.is_dir():
                existing_targets.append(item.name)

    draw_header()

    target = None

    if existing_targets:
        choice = questionary.select(
            "Select an existing target or add a new one:",
            choices=existing_targets + ["➕ Add a target", "⬅ Back"],
            pointer="➤"
        ).ask()

        if choice == "⬅ Back" or not choice:
            return

        if choice == "➕ Add a target":
            draw_header()
            target = questionary.text("Enter target (IP / domain / CIDR network e.g. 192.168.1.0/24):").ask()
            if not target:
                return
        else:
            target_file = client_folder / choice / "target.txt"
            if target_file.exists():
                target = target_file.read_text(encoding="utf-8").strip()
            else:
                target = choice
    else:
        draw_header()
        target = questionary.text("Enter target (IP / domain / CIDR network e.g. 192.168.1.0/24):").ask()
        if not target:
            return
    
    try:
        with scan_lock():
            _prepare_and_scan(client_folder, target)
    except EngineBusy as e:
        console.print(f"\n[bold red]{e}[/bold red]")

    questionary.press_any_key_to_continue().ask()


def _edit_scope(client, target):
    """Offer to describe the scope in a text editor. Returns the file of the scope, or None without a scope."""
    file = scopes.file_of(client, target)
    scope = scopes.load(client, target)
    question = f"Edit the scope of this target ({scopes.summary(scope)})?" if scope else \
        "Describe the scope (targets, accounts, technologies, out of scope, forbidden)?"
    if questionary.confirm(question, default=False).ask():
        text = "# One entry per line. Replace \"(saved)\" to change a password.\n\n" + scopes.to_text(scope or scopes.EMPTY)
        with tempfile.TemporaryDirectory() as folder:
            draft = Path(folder) / "scope.txt"
            draft.write_text(text, encoding="utf-8")
            while _open_editor(draft):
                try:
                    scope = scopes.save(client, target, scopes.parse(draft.read_text(encoding="utf-8-sig")))
                    console.print(f"[bold green]Scope saved:[/bold green] {scopes.summary(scope) if scope else 'none'}")
                    break
                except ValueError as e:
                    console.print(f"\n[bold red]{e}[/bold red]")
                    if not questionary.confirm("Open the editor again?", default=True).ask():
                        raise
            else:
                raise ValueError("The scope was not changed, so the scan did not start.")
    return file if scope else None


def _ask_resume(folder, target):
    """Whether to finish the scan of this folder, when it was interrupted. None to go back."""
    try:
        report = interrupted(folder, target)
    except ValueError:
        return False
    done, total = len(report["subdomains"]), len(report["resume"]["hosts"])
    choice = questionary.select(
        f"The last scan of this target was interrupted: {done} of {total} hosts are finished.",
        choices=[questionary.Choice("Finish it, with the same options", value="resume"),
                 questionary.Choice("Start again, and keep it with the previous scans", value="new"),
                 questionary.Choice("⬅ Back", value="back")],
        pointer="➤",
    ).ask()
    return {"resume": True, "new": False}.get(choice)


def _prepare_and_scan(client_folder, target):
    try:
        check_target(target)
        resume = _ask_resume(client_folder / safe_name(target), target)
        if resume is None:
            return
        scope_file = _edit_scope(client_folder.name, target)
        options = ["--resume"] if resume else _choose_options(client_folder / safe_name(target), scopes.load(client_folder.name, target))
        if options is None:
            return
        output_dir = client_folder / safe_name(target) if resume else prepare_output_dir(client_folder, target)
    except ValueError as e:
        console.print(f"\n[bold red]{e}[/bold red]")
        return

    args = [
        "-t", target,
        "--threads", "16",
        "--crawl-depth", "2",
        "--max-pages", "150",
        "--output-dir", str(output_dir),
        *options
    ]
    if scope_file:
        args += ["--scope", str(scope_file)]

    console.print("\n[bold red]Launching scan...[/bold red] [dim]Ctrl+C stops it.[/dim]")

    loading("Initializing engine...")

    code = run_scan(args)

    readable = print_summary(output_dir / "report.json", console)
    if code == 0 and not readable and not (output_dir / "ai_scan").exists():
        console.print("\n[bold red]No host was analysed.[/bold red] The messages above say why.")
    elif code == 0:
        console.print("\n[bold green]Scan completed.[/bold green]")
    elif code == CTRL_C:
        console.print("\n[bold yellow]Scan stopped.[/bold yellow] The hosts already analysed are kept.")
    else:
        console.print("\n[bold red]The scan failed.[/bold red] The messages above say why.")
    console.print(f"[dim]Results: {escape(str(output_dir))}[/dim]")


def run_scan(args):
    """Run main.py in its own process, so that Ctrl+C stops the scan and not the menu. Returns its exit code."""
    previous = signal.signal(signal.SIGINT, lambda *_: None)
    try:
        return subprocess.Popen([sys.executable, str(BASE_DIR / "main.py"), *args]).wait()
    finally:
        signal.signal(signal.SIGINT, previous)


def _choose_options(output_dir, scope):
    """The choices of the New scan screen of the app. Returns options of main.py, or None to go back."""
    now = settings.read_settings()
    provider = ai_providers.PROVIDERS[now["aiProvider"]]
    by_ai = now["ai"] and now[f"{provider.id}Key"]
    mode, nmap_args = resolve_nmap_mode_from_env()
    wanted = {check.key for check in checks.CHECKS if not checks.forbidden(check, scope)}
    pdf = True
    told = None  # the last list of missing tools

    names = ["Nmap", *checks.ALWAYS_USED, *(check.tool for check in checks.CHECKS if check.tool)]
    with console.status("Checking the scanning tools..."):
        absent = tools.missing(names)
    if "Nmap" in absent:
        console.print("\n[bold red]Nmap is not installed. No scan can run without it.[/bold red] See Tools in the menu.")
        return None
    if by_ai:
        console.print(f"\n[bold yellow]{provider.name} will run this scan{' and keep to the scope' if scope else ''}. "
                      "It chooses the commands, so there is no check to select.[/bold yellow]")
        if scope and scope["credentials"]:
            console.print(f"[bold yellow]The accounts of the scope and their passwords are sent to {provider.company}.[/bold yellow]")
    elif now["ai"]:
        console.print(f"\n[yellow]The AI scan is on but has no {provider.company} key. The standard scan will run.[/yellow]")
    if (output_dir / "report.json").exists() or (output_dir / "ai_scan").exists():
        console.print("[dim]This target was already scanned. Those results will be archived in backup/.[/dim]")

    while True:
        choices = [questionary.Choice("Start the scan", "start")]
        if not by_ai:
            needed = [*checks.ALWAYS_USED, *(check.tool for check in checks.CHECKS if check.key in wanted)]
            skipped = [name for name in absent if name in needed]
            if skipped and skipped != told:
                told = skipped
                console.print(f"[yellow]Not installed, so their steps will be skipped: {', '.join(skipped)}. "
                              "See Tools in the menu.[/yellow]")
            choices += [questionary.Choice(f"Ports: {_describe_nmap_mode(mode, nmap_args)}", "nmap"),
                        questionary.Choice(f"Checks: {len(wanted)} of {len(checks.CHECKS)}", "checks"),
                        questionary.Choice(f"PDF report: {'yes' if pdf else 'no'}", "pdf")]
        choice = questionary.select("Options of this scan:", choices=[*choices, questionary.Choice("⬅ Back", "back")],
                                    pointer="➤").ask()
        if choice == "start":
            break
        if choice == "nmap":
            mode, nmap_args = _ask_nmap_mode(mode, nmap_args) or (mode, nmap_args)
        elif choice == "checks":
            wanted = _ask_checks(wanted, scope, absent, now["shodanKey"])
        elif choice == "pdf":
            pdf = not pdf
        else:
            return None

    options = ["--nmap-mode", mode]
    if mode == "custom":
        options.append(f"--nmap-args={nmap_args}")
    options += [check.switch for check in checks.CHECKS if check.key not in wanted]
    return [*options, "--pdf"] if pdf else options


def _ask_checks(wanted, scope, absent, shodan_key):
    choices, group = [], None
    for check in checks.CHECKS:
        if check.group != group:
            group = check.group
            choices.append(questionary.Separator(f"── {group} ──"))
        note = f" (needs {check.tool})" if check.tool in absent else \
            " (public data only, without a key)" if check.key == "shodan" and not shodan_key else ""
        choices.append(questionary.Choice(
            check.label + note, check.key, checked=check.key in wanted,
            disabled="forbidden by the scope" if checks.forbidden(check, scope) else None))
    chosen = questionary.checkbox("Checks to run:", choices=choices, pointer="➤").ask()
    return wanted if chosen is None else set(chosen)


# =========================
# CONFIG EDITOR
# =========================
_NMAP_MODE_LABELS = {
    "auto":   "Auto — masscan ports, else full scan (default)",
    "full":   "Full scan — all 65535 ports (-p-)",
    "top200": "Top 200 — 200 most common ports",
    "custom": "Custom — your own nmap arguments",
}


def _describe_nmap_mode(mode, custom_args=""):
    if mode == "custom":
        return f"Custom → nmap {custom_args + ' ' if custom_args else ''}<target>"
    return _NMAP_MODE_LABELS.get(mode, mode)


def _ensure_env_file():
    # Locate .env — same logic as main.py
    env_file = BASE_DIR / ".env"
    if ensure_env_file(env_file):
        console.print("[bold yellow].env created[/bold yellow]")
    return env_file


def _reload_env(env_file):
    # Reload .env into os.environ so the new config takes effect immediately
    try:
        from dotenv import load_dotenv
        load_dotenv(env_file, override=True)
        console.print("\n[bold green].env reloaded successfully.[/bold green]")
    except ImportError:
        console.print("\n[bold yellow].env saved but python-dotenv not installed — restart to apply changes.[/bold yellow]")


def handle_config():
    choice = questionary.select(
        "Config:",
        choices=["Nmap scan settings", "Shodan API key", "AI settings", "PDF report", "Edit .env file", "⬅ Back"],
        pointer="➤"
    ).ask()

    if choice == "Nmap scan settings":
        handle_nmap_config()
    elif choice == "Shodan API key":
        handle_shodan_config()
    elif choice == "AI settings":
        handle_ai_config()
    elif choice == "PDF report":
        handle_pdf_config()
    elif choice == "Edit .env file":
        handle_env_editor()


def _save(changes):
    """Save settings and use them at once. Tells the user when one is not valid."""
    env_file = _ensure_env_file()
    try:
        settings.save_settings(changes)
        _reload_env(env_file)
    except ValueError as e:
        console.print(f"[bold red]{e}[/bold red]")


def _ask_key(company):
    """The new key, empty to remove the saved one, or None to keep it."""
    return questionary.password(f"API key of {company} (empty: remove it, Ctrl+C: keep it):").ask()


def handle_shodan_config():
    saved = settings.read_settings()["shodanKey"]
    console.print(f"\n[bold cyan]Shodan API key:[/bold cyan] {'saved' if saved else 'none'}")
    console.print("[dim]Without a key, only the public database of Shodan is used: ports and CVEs, "
                  "without the details.[/dim]")
    key = _ask_key("Shodan")
    if key is not None:
        _save({"shodanKey": key})
        questionary.press_any_key_to_continue().ask()


def handle_pdf_config():
    """Name, logo and signature printed on the PDF reports."""
    images = {"logo": "Logo", "sign": "Signature"}
    while True:
        now = settings.read_settings()
        choice = questionary.select("PDF report:", choices=[
            questionary.Choice(f"Name ({now['name'] or 'none'})", "name"),
            *(questionary.Choice(f"{label} ({'added' if now['images'][kind] else 'none'})", kind)
              for kind, label in images.items()),
            questionary.Choice("⬅ Back", "back")], pointer="➤").ask()
        if choice == "name":
            name = questionary.text("Name printed on each report:", default=now["name"]).ask()
            if name is not None:
                settings.save_settings({"name": name})
        elif choice in images:
            file = questionary.path(f"{images[choice]}, a PNG or JPEG file:").ask()
            if file:
                try:
                    settings.set_image(choice, os.path.expanduser(file.strip().strip("\"'")))
                    console.print(f"[bold green]{images[choice]} saved.[/bold green]")
                except ValueError as e:
                    console.print(f"[bold red]{e}[/bold red]")
        else:
            return


def handle_ai_config():
    """Keys and models of each AI, and the one that scans use."""
    while True:
        now = settings.read_settings()
        used = ai_providers.PROVIDERS[now["aiProvider"]]
        console.print(f"\n[bold cyan]AI scan:[/bold cyan] {'on' if now['ai'] else 'off'}, with {used.name}")
        if now["ai"] and not now[f"{used.id}Key"]:
            console.print(f"[bold yellow]{used.name} has no API key: the standard scan runs.[/bold yellow]")

        choices = [questionary.Choice(f"Turn the AI scan {'off' if now['ai'] else 'on'}", ("ai", None))]
        for provider in ai_providers.PROVIDERS.values():
            if provider is not used:
                choices.append(questionary.Choice(f"Use {provider.name} instead of {used.name}", ("use", provider)))
        for provider in ai_providers.PROVIDERS.values():
            state = "saved" if now[f"{provider.id}Key"] else "none"
            choices += [questionary.Choice(f"{provider.name}: API key ({state})", ("key", provider)),
                        questionary.Choice(f"{provider.name}: model ({now[f'{provider.id}Model']})", ("model", provider))]
        choices.append(questionary.Choice(f"Report language ({now['language'].capitalize()})", ("language", None)))
        choice = questionary.select("AI settings:", choices=[*choices, questionary.Choice("⬅ Back", "back")],
                                    pointer="➤").ask()
        if not choice or choice == "back":
            return
        action, provider = choice
        changes = None
        if action == "use":
            changes = {"aiProvider": provider.id}
        elif action == "ai":
            changes = _ask_ai_switch(now["ai"], used)
        elif action == "key":
            key = _ask_key(provider.company)
            changes = None if key is None else {f"{provider.id}Key": key}
        elif action == "language":
            language = _ask_language(now["language"])
            changes = {"language": language} if language else None
        else:
            model = _ask_ai_model(provider, now[f"{provider.id}Model"])
            changes = {f"{provider.id}Model": model} if model else None
        if changes:
            _save(changes)


def _ask_language(current):
    names = ["english", "french", "spanish", "german", "italian", "portuguese"]
    if current not in names:
        names.append(current)
    return questionary.select("Language of the AI reports, and of how to fix each finding (French or English):", choices=[
        questionary.Choice(name.capitalize(), name) for name in names], default=current, pointer="➤").ask()


def _ask_ai_switch(on, provider):
    if on:
        return {"ai": False}
    console.print(f"[yellow]The AI chooses commands that run on this computer, and a scanned site can influence its "
                  f"choices. Scan results, and the scope with its passwords, are sent to {provider.company}.[/yellow]")
    return {"ai": True} if questionary.confirm("Turn the AI scan on?", default=False).ask() else None


def _ask_ai_model(provider, current):
    try:
        models = settings.list_models(provider.id)
    except ValueError as e:
        console.print(f"[yellow]{e} These are the usual models.[/yellow]")
        models = ai_providers.known_models(provider)
    if all(model["id"] != current for model in models):
        models = [{"id": current, "name": current}, *models]
    choices = [questionary.Choice(m["name"] if m["name"] == m["id"] else f"{m['name']} ({m['id']})", m["id"])
               for m in models]
    return questionary.select(f"Model of {provider.name}:", choices=choices, default=current, pointer="➤").ask()


def handle_nmap_config():
    env_file = _ensure_env_file()
    current = resolve_nmap_mode_from_env()

    console.print(f"\n[bold cyan]Current Nmap mode:[/bold cyan] {_describe_nmap_mode(*current)}\n")
    chosen = _ask_nmap_mode(*current)
    if not chosen:
        return
    mode, custom_args = chosen

    set_env_values(env_file, {**nmap_env(mode), "CUSTOM_NMAP_ARGS": custom_args})
    console.print(f"\n[bold green]Nmap mode saved:[/bold green] {_describe_nmap_mode(mode, custom_args)}")
    _reload_env(env_file)
    questionary.press_any_key_to_continue().ask()


def _ask_nmap_mode(current_mode, current_args):
    """Returns (mode, custom arguments), or None to change nothing."""
    choice = questionary.select(
        "Select the Nmap scan mode:",
        choices=list(_NMAP_MODE_LABELS.values()) + ["⬅ Back"],
        default=_NMAP_MODE_LABELS[current_mode],
        pointer="➤"
    ).ask()
    if not choice or choice == "⬅ Back":
        return None
    mode = next(k for k, v in _NMAP_MODE_LABELS.items() if v == choice)
    if mode != "custom":
        return mode, current_args

    console.print("[dim]Any nmap options. The target and -oX <file> are appended automatically.[/dim]")
    console.print("[dim]Example: -sV -sC -p 1-10000 -T4 --script vuln[/dim]")
    console.print("[dim]Leave empty to run plain: nmap <target>[/dim]")

    def _validate(text):
        try:
            split_custom_args(text)
        except ValueError as e:
            return f"Invalid arguments: {e}"
        return True

    custom_args = questionary.text("Custom nmap arguments:", default=current_args, validate=_validate).ask()
    return None if custom_args is None else (mode, custom_args.strip())


def handle_env_editor():
    env_file = _ensure_env_file()

    console.print(f"\n[bold cyan]Editing:[/bold cyan] {env_file}")
    console.print("[dim]Save and close the editor to return to the menu.[/dim]\n")

    if _open_editor(env_file):
        _reload_env(env_file)
    questionary.press_any_key_to_continue().ask()


def _open_editor(file):
    """Open a file and wait until the user closes it. False without an editor."""
    # Pick editor: honour $EDITOR, fall back to platform default
    editor = os.environ.get("EDITOR", "")
    if not editor:
        if sys.platform.startswith("win"):
            editor = "notepad"
        elif shutil.which("nano"):
            editor = "nano"
        elif shutil.which("vi"):
            editor = "vi"
        else:
            editor = "vi"

    try:
        subprocess.call([editor, str(file)])
        return True
    except FileNotFoundError:
        console.print(f"[bold red]Editor '{editor}' not found.[/bold red] Set the EDITOR env var.")
        return False


# =========================
# TOOLS
# =========================
def handle_tools():
    """The scanning tools of this computer, and how to install those that are missing."""
    while True:
        draw_header()
        console.print(f"[bold]AutoRecon engine {engine_version()}[/bold]  [dim]{escape(str(BASE_DIR))}[/dim]\n")
        with console.status("Checking the scanning tools..."):
            found = tools.check_all()

        table = Table("Tool", "Used for", "Version", "How to get it")
        for tool in found:
            table.add_row(tool["name"] + (" (required)" if tool["required"] else ""), tool["usedFor"],
                          (tool["version"] or "Installed") if tool["installed"] else "[red]Not installed[/red]",
                          escape(tool["source"] or tool["manual"] or ""))
        console.print(table)

        choice = questionary.select("Tools:", choices=[
            *(questionary.Choice(f"Install {tool['name']} ({tool['source']})", tool["name"])
              for tool in found if tool["source"]),
            questionary.Choice("Check again", "again"), questionary.Choice("⬅ Back", "back")], pointer="➤").ask()
        if choice == "again":
            continue
        if not choice or choice == "back":
            return
        try:
            app_jobs.install_tool({"tool": choice}, lambda line: console.print(line, markup=False, style="dim"))
            console.print(f"\n[bold green]{choice} is installed.[/bold green]")
        except KeyboardInterrupt:
            console.print("\n[bold yellow]Installation stopped.[/bold yellow]")
        except (RuntimeError, OSError) as e:
            console.print(f"\n[bold red]{escape(str(e))}[/bold red]")
        questionary.press_any_key_to_continue().ask()


# =========================
# PLUGINS
# =========================
def handle_plugins():
    draw_header()

    plugins = load_plugins()

    if not plugins:
        console.print("[bold yellow]No plugins detected.[/bold yellow]")
        questionary.press_any_key_to_continue().ask()
        return

    plugin_choices = [f"{p.name} - {p.description}" for p in plugins]

    selected = questionary.select(
        "Select a plugin:",
        choices=plugin_choices + ["⬅ Back"],
        pointer="➤"
    ).ask()

    if not selected or selected == "⬅ Back":
        return

    index = plugin_choices.index(selected)
    plugin = plugins[index]

    draw_header()
    console.print(f"[bold red]Launching plugin:[/bold red] [bold]{plugin.name}[/bold]\n")

    try:
        plugin.run(context={
            "console": console,
            "questionary": questionary,
            "logger": log,
            "draw_header": draw_header,
        })
    except TypeError:
        try:
            plugin.run()
        except TypeError:
            plugin.run("")

    console.print("\n[bold green]Plugin finished.[/bold green]")
    questionary.press_any_key_to_continue().ask()


if __name__ == "__main__":
    add_python_tools()
    check_dependencies()
    main_menu()