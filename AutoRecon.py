import os
import sys
import shutil
import subprocess
import tempfile
import questionary
import logging
from pathlib import Path
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from main import main as recon_main
from core.banner import print_banner
from core.plugin_loader import load_plugins
from core.result_browser import browse_results
from core.client_folder_select import select_or_create_client_folder
from core.engine import EngineBusy, scan_lock
from core.scan_prep import check_target, prepare_output_dir
from core import ai_providers
from core import scope as scopes
from core import settings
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


def _prepare_and_scan(client_folder, target):
    try:
        check_target(target)
        scope_file = _edit_scope(client_folder.name, target)
        output_dir = prepare_output_dir(client_folder, target)
    except ValueError as e:
        console.print(f"\n[bold red]{e}[/bold red]")
        return

    # Nmap mode set in Config (.env) is used as-is; otherwise ask as before
    nmap_mode, nmap_custom_args = resolve_nmap_mode_from_env()
    if nmap_mode == "auto":
        full_scan = questionary.confirm(
            "Run FULL Nmap scan (all ports)?",
            default=False
        ).ask()
    else:
        full_scan = False
        console.print(f"[bold cyan]Nmap mode (from Config):[/bold cyan] {_describe_nmap_mode(nmap_mode, nmap_custom_args)}")

    args = [
        "-t", target,
        "--threads", "16",
        "--crawl-depth", "2",
        "--max-pages", "150",
        "--pdf",
        "--output-dir", str(output_dir)
    ]

    if full_scan:
        args.append("--full")
    if scope_file:
        args += ["--scope", str(scope_file)]

    console.print("\n[bold red]Launching scan...[/bold red]")

    loading("Initializing engine...")

    recon_main(args)

    console.print("\n[bold green]Scan completed.[/bold green]")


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
        choices=["Nmap scan settings", "AI settings", "Edit .env file", "⬅ Back"],
        pointer="➤"
    ).ask()

    if choice == "Nmap scan settings":
        handle_nmap_config()
    elif choice == "AI settings":
        handle_ai_config()
    elif choice == "Edit .env file":
        handle_env_editor()


def handle_ai_config():
    """Keys and models of each AI, and the one that scans use."""
    env_file = _ensure_env_file()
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
            key = questionary.password(f"API key of {provider.company} (empty: remove it):").ask()
            changes = None if key is None else {f"{provider.id}Key": key}
        else:
            model = _ask_ai_model(provider, now[f"{provider.id}Model"])
            changes = {f"{provider.id}Model": model} if model else None
        if changes:
            try:
                settings.save_settings(changes)
                _reload_env(env_file)
            except ValueError as e:
                console.print(f"[bold red]{e}[/bold red]")


def _ask_ai_switch(on, provider):
    if on:
        return {"ai": False}
    console.print(f"[yellow]The AI chooses commands that run on this computer, and a scanned site can influence its "
                  f"choices. Scan results are sent to {provider.company}.[/yellow]")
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
    current_mode, current_args = resolve_nmap_mode_from_env()

    console.print(f"\n[bold cyan]Current Nmap mode:[/bold cyan] {_describe_nmap_mode(current_mode, current_args)}\n")

    labels = list(_NMAP_MODE_LABELS.values())
    choice = questionary.select(
        "Select the Nmap scan mode:",
        choices=labels + ["⬅ Back"],
        default=_NMAP_MODE_LABELS[current_mode],
        pointer="➤"
    ).ask()
    if not choice or choice == "⬅ Back":
        return
    mode = next(k for k, v in _NMAP_MODE_LABELS.items() if v == choice)

    custom_args = current_args
    if mode == "custom":
        console.print("[dim]Any nmap options. The target and -oX <file> are appended automatically.[/dim]")
        console.print("[dim]Example: -sV -sC -p 1-10000 -T4 --script vuln[/dim]")
        console.print("[dim]Leave empty to run plain: nmap <target>[/dim]")

        def _validate(text):
            try:
                split_custom_args(text)
            except ValueError as e:
                return f"Invalid arguments: {e}"
            return True

        custom_args = questionary.text(
            "Custom nmap arguments:",
            default=current_args or "",
            validate=_validate
        ).ask()
        if custom_args is None:
            return
        custom_args = custom_args.strip()

    set_env_values(env_file, {**nmap_env(mode), "CUSTOM_NMAP_ARGS": custom_args or ""})
    console.print(f"\n[bold green]Nmap mode saved:[/bold green] {_describe_nmap_mode(mode, custom_args)}")
    _reload_env(env_file)
    questionary.press_any_key_to_continue().ask()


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
    check_dependencies()
    main_menu()