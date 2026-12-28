import subprocess
import platform


def ping(target, on_line):
    """Ping target, call on_line for each line of output and return the exit code."""
    if not target or target.startswith("-") or any(c.isspace() for c in target):
        raise ValueError(f"Invalid target: {target!r}")

    if platform.system() == "Windows":
        cmd = ["ping", target]
    else:
        cmd = ["ping", "-c", "4", target]

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="oem" if platform.system() == "Windows" else None,
        errors="replace"
    )
    for line in process.stdout:
        on_line(line.strip())
    return process.wait()


class Plugin:
    name = "Ping"
    description = "Ping a target IP or domain"

    def run_app(self, values, log):
        """Called by the desktop app with the fields of manifest.json."""
        if ping(values["target"], log):
            raise RuntimeError("The host did not answer. It may still be up: many hosts ignore pings.")

    def run(self, context=None):
        console = context.get("console") if context else None
        questionary = context.get("questionary") if context else None

        if console:
            console.print("[bold red]Ping Plugin[/bold red]\n")

        if questionary:
            target = questionary.text(
                "Enter IP or domain to ping:"
            ).ask()
        else:
            target = input("Enter IP or domain to ping: ")

        if not target:
            if console:
                console.print("[yellow]No target provided.[/yellow]")
            return

        if console:
            console.print(f"\n[bold]Pinging {target}...[/bold]\n")

        try:
            ping(target, console.print if console else print)

        except Exception as e:
            if console:
                console.print(f"[red]Error executing ping: {e}[/red]")
            else:
                print(f"Error executing ping: {e}")