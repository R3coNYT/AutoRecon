import argparse
import os
from pathlib import Path
from core import ai_providers
from core.orchestrator import run_audit
from core.nmap_scan import NMAP_MODES, resolve_nmap_mode_from_env, split_custom_args
from core.logger import setup_logging
from core.scan_prep import interrupted, keep_previous
from core.engine import EngineBusy, scan_lock
from core.scope import read_file, summary
from core.stop import stop_on_ctrl_c

# Load .env from the project root (if present) — populates os.environ
try:
    from dotenv import load_dotenv
    # Try alongside this script first, then fall back to cwd
    _env_file = Path(__file__).parent / ".env"
    if not _env_file.exists():
        _env_file = Path.cwd() / ".env"
    load_dotenv(_env_file, override=True)
except ImportError:
    pass  # python-dotenv not installed; rely on environment variables only

def build_parser():
    p = argparse.ArgumentParser(
        prog="recon-audit",
        description="Professional Recon & Audit Framework (authorized targets only)."
    )
    p.add_argument("-t", "--target", required=True, help="Root domain (example.com)")
    p.add_argument("--threads", type=int, default=12, help="Worker threads (default: 12)")
    p.add_argument("--crawl-depth", type=int, default=2, help="Crawler depth per subdomain (default: 2)")
    p.add_argument("--max-pages", type=int, default=120, help="Max pages per subdomain (default: 120)")
    p.add_argument("--timeout", type=int, default=7, help="HTTP timeout seconds (default: 7)")
    p.add_argument("--no-nvd", action="store_true", help="Disable NVD CVE lookup")
    p.add_argument("--no-crawl", action="store_true", help="Disable crawling")
    p.add_argument("--no-xss", action="store_true", help="Disable reflected XSS scanning")
    p.add_argument("--no-sqli", action="store_true", help="Disable SQL injection scanning (SQLmap)")
    p.add_argument("--no-dir-bruteforce", action="store_true", help="Disable directory brute-forcing")
    p.add_argument("--no-dns-audit", action="store_true", help="Disable DNS security audit (AXFR, SPF/DMARC)")
    p.add_argument("--no-service-checks", action="store_true", help="Disable service-specific checks (FTP, SSH, Redis...)")
    p.add_argument("--no-takeover", action="store_true", help="Disable subdomain takeover detection")
    p.add_argument("--no-screenshot", action="store_true", help="Disable web screenshots (gowitness)")
    p.add_argument("--no-shodan", action="store_true", help="Disable Shodan IP lookup")
    p.add_argument("--no-cloud-buckets", action="store_true", help="Disable cloud bucket detection (S3, GCS, Azure)")
    p.add_argument("--no-param-discovery", action="store_true", help="Disable parameter discovery (arjun)")
    p.add_argument("--no-theharvester", action="store_true", help="Disable subdomain OSINT (theHarvester)")
    p.add_argument("--no-jwt", action="store_true", help="Disable JWT token analysis")
    p.add_argument("--no-dom-xss", action="store_true", help="Disable DOM XSS scan (Playwright)")
    p.add_argument("--shodan-key", default=None, metavar="KEY",
                   help="Shodan API key (overrides SHODAN_API_KEY env var)")
    p.add_argument("--scan-rate-delay", type=float, default=0.0, metavar="SECONDS",
                   help="Delay in seconds between parallel scan submissions (default: 0.0)")
    p.add_argument("--nmap-timeout", type=int, default=None, metavar="SECONDS",
                   help="Nmap timeout for standard/targeted scans in seconds (default: 300).")
    p.add_argument("--nmap-timeout-full", type=int, default=None, metavar="SECONDS",
                   help="Nmap timeout for full-port scans (-p-) in seconds (default: 1200). "
                        "Increase this on slow machines or remote targets.")
    p.add_argument("--nmap-concurrency", type=int, default=2, metavar="N",
                   help="Max concurrent Nmap scans (default: 2). Lower this on VMs with few cores "
                        "to prevent resource contention and timeouts.")
    p.add_argument("--pdf", action="store_true", help="Generate PDF report")
    p.add_argument("--json", action="store_true", help="Always write JSON report")
    p.add_argument("--full", action="store_true", help="Same as --nmap-mode full")
    p.add_argument("--nmap-mode", choices=NMAP_MODES, default=None,
                   help="Ports of this scan: auto (those masscan finds), full (all), top200 or custom "
                        "(default: the one of the settings)")
    p.add_argument("--nmap-args", default=None, metavar="ARGS",
                   help="Your own Nmap arguments for this scan, with an equals sign: --nmap-args=\"-sV -p 1-1000\"")
    p.add_argument("--scope", default=None, metavar="FILE",
                   help="Targets, accounts, technologies, exclusions and forbidden tests: a text file with one title "
                        "per part (see the README), or a JSON file")
    p.add_argument("--output-dir", help="Custom output directory", default=None)
    p.add_argument("--resume", action="store_true",
                   help="Finish the interrupted scan of --output-dir: only its missing hosts, with the options it had")
    return p


# What is about this run, not about what the scan looks for
_NOT_RESUMED = {"target", "threads", "scope", "output_dir", "resume", "shodan_key", "json", "full"}


def _resume(parser, args) -> dict:
    """Give the options of the interrupted scan to this one, so that all its hosts are checked in the same way."""
    if not args.output_dir:
        parser.error("--resume needs --output-dir")
    try:
        report = interrupted(Path(args.output_dir), args.target)
    except ValueError as e:
        raise SystemExit(str(e))
    for name, value in report["resume"]["options"].items():
        if hasattr(args, name) and name not in _NOT_RESUMED:
            setattr(args, name, value)
    args.full = False
    return report


def _check_nmap(parser, args):
    """Turn --full and --nmap-args into a mode, or stop with a message."""
    if args.full:
        if args.nmap_mode not in (None, "full"):
            parser.error("--full and --nmap-mode contradict each other")
        args.nmap_mode = "full"
    if args.nmap_args is not None:
        if args.nmap_mode not in (None, "custom"):
            parser.error("--nmap-args only works with --nmap-mode custom")
        args.nmap_mode = "custom"
        try:
            split_custom_args(args.nmap_args)
        except ValueError as e:
            parser.error(f"invalid Nmap arguments: {e}")


def ai_enabled() -> bool:
    """AI replaces the standard scan when it is on and the active one has a key."""
    on = os.environ.get("ENABLE_AI", "false").strip().lower() in ("true", "1", "yes")
    return on and bool(ai_providers.key_of(ai_providers.active()))


def main(cli_args=None):
    parser = build_parser()
    args = parser.parse_args(cli_args)
    with scan_lock():
        before = _resume(parser, args) if args.resume else None
        _check_nmap(parser, args)
        return _run(args, before)


def _run(args, before=None):
    """before: the report of the interrupted scan to finish."""
    # First: a scope that cannot be read must stop everything
    try:
        scope = read_file(args.scope) if args.scope else None
    except (OSError, ValueError) as e:
        raise SystemExit(f"The scope cannot be used: {e}")

    if args.output_dir and not before:
        keep_previous(Path(args.output_dir), args.target, Path(__file__).resolve().parent / "results")
    log = setup_logging(args.target, args.output_dir)
    log.info("Starting audit for target: %s", args.target)
    if scope:
        log.info("Scope: %s", summary(scope))

    # ── AI configuration (from .env / environment) ────────────────────────
    enable_ai_env = os.environ.get("ENABLE_AI", "false").strip().lower()
    enable_ai = enable_ai_env in ("true", "1", "yes") and not before  # only a standard scan can be finished
    ai_provider = ai_providers.active()
    ai_api_key = ai_providers.key_of(ai_provider)
    ai_report_language = os.environ.get("AI_REPORT_LANGUAGE", "english").strip() or "english"

    # ── Nmap configuration (from .env, the options of this scan override) ─
    nmap_mode, nmap_custom_args = resolve_nmap_mode_from_env()
    nmap_mode = args.nmap_mode or nmap_mode
    if args.nmap_args is not None:
        nmap_custom_args = args.nmap_args.strip()

    if enable_ai and not ai_api_key:
        log.warning(
            "ENABLE_AI=true but %s is not set — AI mode disabled. "
            "Add your key to the .env file.", ai_provider.key_env
        )
        enable_ai = False

    result_paths = run_audit(
        target=args.target,
        threads=args.threads,
        crawl_depth=args.crawl_depth,
        max_pages=args.max_pages,
        timeout=args.timeout,
        use_nvd=(not args.no_nvd),
        do_crawl=(not args.no_crawl),
        do_xss=(not args.no_xss),
        do_sqli=(not args.no_sqli),
        do_dir_bruteforce=(not args.no_dir_bruteforce),
        do_dns_audit=(not args.no_dns_audit),
        do_service_checks=(not args.no_service_checks),
        do_takeover=(not args.no_takeover),
        do_screenshot=(not args.no_screenshot),
        do_shodan=(not args.no_shodan),
        do_cloud_buckets=(not args.no_cloud_buckets),
        do_param_discovery=(not args.no_param_discovery),
        do_theharvester=(not args.no_theharvester),
        do_jwt=(not args.no_jwt),
        do_dom_xss=(not args.no_dom_xss),
        shodan_api_key=args.shodan_key,
        scan_rate_delay=args.scan_rate_delay,
        nmap_timeout=args.nmap_timeout,
        nmap_concurrency=args.nmap_concurrency,
        nmap_timeout_full=args.nmap_timeout_full,
        generate_pdf=args.pdf,
        write_json=(args.json or True),
        full_scan=(nmap_mode == "full"),
        nmap_mode=nmap_mode,
        nmap_custom_args=nmap_custom_args,
        output_dir=args.output_dir,
        enable_ai=enable_ai,
        ai_provider=ai_provider.id,
        ai_api_key=ai_api_key,
        ai_model=ai_providers.model_of(ai_provider),
        ai_report_language=ai_report_language,
        scope=scope,
        before=before,
        options={**{name: value for name, value in vars(args).items() if name not in _NOT_RESUMED},
                 "nmap_mode": nmap_mode, "nmap_args": nmap_custom_args if nmap_mode == "custom" else None},
    )

    log.info("")
    log.info("Done. Results: %s", result_paths)
    return result_paths

if __name__ == "__main__":
    from core.app_bridge import add_python_tools
    add_python_tools()
    stop_on_ctrl_c(build_parser().parse_args().output_dir)
    try:
        main()
    except EngineBusy as e:
        raise SystemExit(str(e))
