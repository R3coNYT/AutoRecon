"""Runs the real app bridge with fake scan tools. Usage: fake_engine.py <results dir> <scenario>"""
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import app_bridge, scope  # noqa: E402

results, scenario = Path(sys.argv[1]), sys.argv[2]
SLEEP = [sys.executable, "-c", "import time; time.sleep(120)"]


def prepare():
    import core.orchestrator as orchestrator
    import fakes
    fakes.install(setattr)
    for key in ("ENABLE_AI", "FULL_NMAP_SCAN", "TOP_200_NMAP_SCAN", "CUSTOM_NMAP_SCAN", "CUSTOM_NMAP_ARGS"):
        os.environ.pop(key, None)

    if scenario == "noisy":
        def masscan(target):
            print("\x1b[31m[masscan_error] Bin not found\x1b[0m")
            subprocess.run([sys.executable, "-c", "print('written by a tool')"])
            from yaspin import yaspin
            with yaspin(text="Waiting...") as spinner:
                time.sleep(0.5)
                spinner.ok("OK")
            logging.getLogger("recon-audit").warning("Shodan failed with key %s", os.environ["SHODAN_API_KEY"])
            return {}
        os.environ["SHODAN_API_KEY"] = "secret-key-123456"
        orchestrator.run_masscan = masscan

    if scenario == "slow":
        def masscan(target):
            # masscan runs in its own session on Linux, with a child here to check the whole tree
            code = f"import subprocess; p = subprocess.Popen({SLEEP!r}); print(p.pid, flush=True); p.wait()"
            process = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                                       **({"start_new_session": True} if os.name != "nt" else {}))
            (results / f"pids-{target}").write_text(f"{process.pid} {process.stdout.readline()}")
            process.wait()
            return {}

        def nmap(host, *args, **kwargs):
            process = subprocess.Popen(SLEEP)
            (results / f"nmap-started-{host}").write_text(str(process.pid))
            process.wait()
            return "", ""

        fake_nmap = orchestrator.nmap_service_scan
        # example.com finishes at once, the other host is still running when the scan is stopped
        orchestrator.run_masscan = lambda t: {} if t == "example.com" else masscan(t)
        orchestrator.nmap_service_scan = lambda t, *a, **k: (fake_nmap if t == "example.com" else nmap)(t, *a, **k)

    if scenario == "failing":
        def analyze(*args, **kwargs):
            raise RuntimeError("boom")
        orchestrator._analyze_subdomain = analyze

    if scenario == "ai":
        os.environ.update(ENABLE_AI="true", OPENAI_API_KEY="sk-secret-123456")
        import main
        main.run_audit = lambda **options: {"base_dir": None, "json": None, "pdf": None, "ai": {}}

    if scenario == "no-nmap":
        orchestrator.nmap_service_scan = lambda *a, **k: ("[nmap_error] nmap was not found", "")

    if scenario == "crash-with-tool":
        def masscan(target):
            if target != "www.example.com":
                time.sleep(60)
            tools = [subprocess.Popen(SLEEP).pid for _ in range(2)]
            (results / f"pids-{target}").write_text(" ".join(map(str, tools)))
            os.write(2, b"simulated crash\n")
            os._exit(3)
        orchestrator.run_masscan = masscan

    if scenario == "crash":
        orchestrator.run_masscan = lambda target: os._exit(3)

    if scenario == "env":
        import json
        import main

        def run_audit(**options):
            options["output_dir"] = str(options["output_dir"])
            (results / "options.json").write_text(json.dumps(options))
            return {"base_dir": None, "json": None, "pdf": None, "ai": None}
        main.run_audit = run_audit


if scenario == "plugin":
    from core import plugin_loader
    plugin_loader.PLUGINS_DIR = results

app_bridge.RESULTS_DIR = results
scope.FOLDER = results / "scopes"
app_bridge.main(prepare)
