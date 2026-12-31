import json
import os
import time
import tempfile
import threading
from contextlib import ExitStack
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from core import events
from core.ai_providers import PROVIDERS
from core.subdomains import run_sublist3r
from core.nmap_scan import nmap_service_scan, infer_scheme_from_nmap
from core.http_probe import probe_base
from core.crawler import crawl_site, normalize
from core.cms_detect import detect_cms
from core.waf_detect import detect_waf
from core.tls_audit import tls_audit
from core.cve_nvd import lookup_nvd
from core.epss import add_scores
from core.review import save_pdf
from core.utils import is_ip, reverse_dns_lookup
from core.ip_enrich import resolve_domain_to_ips, reverse_dns, resolve_hostname, rdap_ip_lookup, geo_ip_api
from core.nmap_parse import parse_nmap_text
from core.risk_score import compute_risk_score
from core.version_matcher import is_version_affected
from core.utils_timer import checks, step_timer
from core.host_discovery import discover_hosts
from core.nmap_xml_parser import add_xml_details, parse_nmap_xml
from core.masscan_scan import run_masscan
from core.httpx_probe import run_httpx
from core.nuclei_scan import limits_of, run_nuclei
from core.scope import Scope
from core.site_watch import SiteWatch
from core.xss_scan import scan_xss
from core.sqli_scan import scan_sqli
from core.security_headers import analyze_security_headers
from core.cookie_audit import analyze_cookies
from core.cors_check import run_cors_checks
from core.dns_audit import run_dns_audit
from core.service_checks import run_service_checks
from core.takeover import check_subdomain_takeover
from core.robots_sitemap import get_seed_urls
from core.http_methods import run_http_method_tests
from core.open_redirect import scan_open_redirects
from core.js_secrets import load_scripts, scan_js_secrets
from core.login import Account, risky, signed_in
from core.dir_bruteforce import run_dir_bruteforce
from core.open_folders import find_open_folders
from core.script_links import explore
from core.screenshot import run_screenshots
from core.shodan_lookup import run_shodan_lookup
from core.cloud_buckets import run_cloud_bucket_detection
from core.param_discovery import run_param_discovery
from core.theharvester import run_theharvester
from core.jwt_analysis import scan_jwt_tokens
from core.dom_xss import scan_dom_xss
from yaspin import yaspin
from yaspin.spinners import Spinners
from tqdm import tqdm
from pathlib import Path
from colorama import Fore, Style
import logging
import ipaddress
import re
from urllib.parse import urlparse

log = logging.getLogger("recon-audit")

def risk_badge(level, score):
    if level == "HIGH":
        return f"{Fore.RED}[ HIGH ]{Style.RESET_ALL} ({score})"
    elif level == "MEDIUM":
        return f"{Fore.YELLOW}[ MEDIUM ]{Style.RESET_ALL} ({score})"
    elif level == "LOW":
        return f"{Fore.GREEN}[ LOW ]{Style.RESET_ALL} ({score})"
    elif level == "POTENTIAL":
        return f"{Fore.MAGENTA}[ POTENTIAL ]{Style.RESET_ALL} ({score})"
    else:
        return f"[ {level} ] ({score})"

# Each one is a run of sqlmap
MAX_SCRIPT_TARGETS = 15

def _analyze_subdomain(sub: str, timeout: int, crawl_depth: int, max_pages: int, do_crawl: bool, use_nvd: bool, base_dir: Path, full_scan=False, do_xss=True, do_sqli=True, do_dir_bruteforce=True, do_dns_audit=True, do_service_checks=True, do_takeover=True, do_screenshot=True, do_shodan=True, do_cloud_buckets=True, do_param_discovery=True, do_theharvester=True, do_jwt=True, do_dom_xss=True, shodan_api_key=None, nmap_semaphore=None, nmap_timeout=None, nmap_timeout_full=None, nmap_mode="auto", nmap_custom_args=None, scope=None, guessed_storage=None, software=None):
    scope = scope or Scope()
    gentle = scope.forbids("load")
    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    with step_timer(f"Full analysis for {sub}"), ExitStack() as watches:
        res = {"subdomain": sub, "checks": []}
        checks.set(res["checks"])

        def not_allowed(step, reason):
            with step_timer(f"{step} ({sub})", host=sub, step=step) as skipped:
                skipped.skip(reason)

        resolved_ips = []

        try:
            if is_ip(sub):
                resolved_ips = [sub]
            else:
                resolved_ips = resolve_domain_to_ips(sub)
        except Exception:
            resolved_ips = []

        res["resolved_ips"] = resolved_ips
        
        if is_ip(sub) and resolved_ips:
            log.info("No IP resolved for %s. %s already IP", sub, sub)
        elif not is_ip(sub) and resolved_ips:
            log.info("Resolved IPs for %s → %s", sub, ", ".join(resolved_ips))
        else:
            log.info("No IP resolved for %s", sub)

        ip_enrichment = []

        for ip in resolved_ips:
            ip_info = {
                "ip": ip,
                "reverse_dns": resolve_hostname(ip),
                "rdap": rdap_ip_lookup(ip),
                "geo": geo_ip_api(ip)
            }

            ip_enrichment.append(ip_info)

        res["ip_enrichment"] = ip_enrichment

        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        if resolved_ips:
            log.info("Enriching IPs: %s", ", ".join(resolved_ips))

        # theHarvester OSINT (emails, extra subdomains) — domain targets only
        res["theharvester"] = {}
        if do_theharvester and not is_ip(sub):
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"theHarvester OSINT ({sub})", host=sub, step="theHarvester") as harvest_step:
                res["theharvester"] = run_theharvester(sub)
                error = res["theharvester"].get("error")
                if error and error != "theHarvester not installed":
                    harvest_step.fail(error)
            h = res["theharvester"]
            if h.get("emails"):
                log.info("theHarvester emails on %s: %s", sub, h["emails"][:5])
            if h.get("subdomains"):
                log.info("theHarvester subdomains on %s: %d", sub, len(h["subdomains"]))

        # DNS audit (zone transfer, SPF/DMARC/DKIM, wildcard)
        res["dns_audit"] = {}
        if do_dns_audit and not is_ip(sub):
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"DNS audit ({sub})", host=sub, step="DNS audit"):
                res["dns_audit"] = run_dns_audit(sub)
            axfr = res["dns_audit"].get("zone_transfer", {})
            if axfr.get("vulnerable"):
                log.info("AXFR zone transfer VULNERABLE on %s", sub)

        # Subdomain takeover check
        res["takeover"] = {}
        if do_takeover and not is_ip(sub):
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"Takeover check ({sub})", host=sub, step="Takeover check"):
                res["takeover"] = check_subdomain_takeover(sub)
            if res["takeover"].get("vulnerable"):
                log.info("Potential takeover on %s → %s", sub, res["takeover"].get("warning"))

        # 1) Masscan (fast port scan)
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        with step_timer(f"Masscan scan {sub}", host=sub, step="Masscan"):
            masscan_results = run_masscan(sub, **({"rate": 1000} if gentle else {}))
        res["masscan"] = masscan_results

        ports = []
        for ip in masscan_results:
            ports.extend(masscan_results[ip])

        if ports:
            log.info("Masscan found ports on %s → %s", sub, ports)
        else:
            log.info("Masscan found no ports on %s", sub)

        # 2) Nmap service scan
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        with step_timer(f"Nmap scan {sub}", host=sub, step="Nmap") as nmap_step:
            _sem = nmap_semaphore if nmap_semaphore is not None else threading.Semaphore(999)
            with _sem:
                with yaspin(Spinners.dots, text=f"Nmap scanning {sub}...") as spinner:

                    if nmap_mode in ("full", "top200", "custom"):
                        # Explicit mode from .env (Config) overrides masscan-driven targeting
                        nmap_txt, xml_path = nmap_service_scan(sub, base_dir / "nmap", mode=nmap_mode, custom_args=nmap_custom_args, timeout=nmap_timeout, timeout_full=nmap_timeout_full)
                    elif ports:
                        port_str = ",".join(map(str, ports))
                        nmap_txt, xml_path = nmap_service_scan(sub, base_dir / "nmap", full_scan=False, ports=port_str, timeout=nmap_timeout)
                    else:
                        nmap_txt, xml_path = nmap_service_scan(sub, base_dir / "nmap", full_scan=True, timeout=nmap_timeout, timeout_full=nmap_timeout_full)

                    spinner.ok("✔")

            if nmap_txt.startswith("[nmap_error]"):
                nmap_step.fail(nmap_txt.splitlines()[0].removeprefix("[nmap_error]").strip())

        res["nmap_raw"] = nmap_txt
        res["nmap_xml"] = xml_path
        res["nmap_structured"] = parse_nmap_text(nmap_txt)
        try:
            add_xml_details(res["nmap_structured"], xml_path)
        except Exception as e:
            log.debug("Nmap XML of %s not used: %s", sub, e)
        scheme = infer_scheme_from_nmap(nmap_txt)
        res["scheme"] = scheme

        open_ports = res["nmap_structured"].get("open_ports", [])
        if open_ports:
            log.info("Open ports detected on %s: %s",
                    sub,
                    [p.get("port") for p in open_ports])
        else:
            log.info("No open ports detected on %s", sub)

        # Service-specific checks (FTP, SSH, SMTP, Redis, MongoDB, SMB)
        res["service_checks"] = {}
        if do_service_checks and open_ports:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"Service checks ({sub})", host=sub, step="Service checks"):
                host_for_checks = resolved_ips[0] if resolved_ips else sub
                res["service_checks"] = run_service_checks(host_for_checks, open_ports)
            warnings = [v.get("warning") for v in res["service_checks"].values() if isinstance(v, dict) and v.get("warning")]
            for w in warnings:
                log.info("Service vuln on %s → %s", sub, w)

        # Shodan IP lookup
        res["shodan"] = {}
        if do_shodan and resolved_ips:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"Shodan lookup ({sub})", host=sub, step="Shodan") as shodan_step:
                res["shodan"] = run_shodan_lookup(resolved_ips, api_key=shodan_api_key, problem=shodan_step.partial)

        # HTTPX probe (fast web detection)
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        with step_timer(f"HTTPX probing {sub}", host=sub, step="HTTPX"):
            urls = []

            for p in open_ports:
                port = p.get("port")

                urls.append(f"{sub}:{port}")


            httpx_base_dir = base_dir / "httpx"
            httpx_base_dir.mkdir(parents=True, exist_ok=True)
            safe_sub = sub.replace("/", "_").replace(":", "_")

            httpx_results = run_httpx(
                urls,
                httpx_base_dir,
                target_name=safe_sub
            )

            httpx_results = [r for r in httpx_results if not scope.excludes_url(str(r.get("url")))]
            res["httpx"] = httpx_results

            if httpx_results:
                log.info("HTTP services detected on %s → %d endpoints", sub, len(httpx_results))
            else:
                log.info("%d HTTP services endpoints detected on %s", len(httpx_results), sub)

        site = next((r["url"] for r in httpx_results if r.get("url")), None)
        site_watch = watches.enter_context(SiteWatch(site, timeout, res["checks"]))

        # Nuclei vulnerability scan
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        with step_timer(f"Nuclei vulnerability scan on ({sub})", host=sub, step="Nuclei") as nuclei_step:
            targets = [r.get("url") for r in httpx_results if r.get("url")]

            nuclei_results = []
            if targets and scope.excluded_part(sub):
                nuclei_step.skip("It cannot avoid the pages of this host that are out of scope")
                res["nuclei"] = []
            elif targets:
                log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
                with step_timer(f"Nuclei scan {sub}"):
                    nuclei_base_dir = base_dir / "nuclei" 
                    nuclei_base_dir.mkdir(parents=True, exist_ok=True)
                    safe_sub = sub.replace("/", "_").replace(":", "_")

                    nuclei_results = run_nuclei(
                        targets,
                        output_dir=nuclei_base_dir,
                        target_name=safe_sub,
                        problem=nuclei_step.partial,
                        limits=limits_of(scope)
                    )

                    res["nuclei"] = nuclei_results

                    if nuclei_results:
                        log.info("Nuclei vulnerabilities found on %s → %d", sub, len(nuclei_results))
                    else:
                        res["nuclei"] = []
                        log.info("%d Nuclei vulnerabilities found on %s", len(nuclei_results), sub)
            else:
                log.info("No HTTP targets to scan with Nuclei on %s", sub)
                res["nuclei"] = []

        site_watch.settle()

        # 2) HTTP probe (headers/html snippet) — all web ports detected by httpx
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        http_probes = []
        with step_timer(f"HTTP probe ({sub})", host=sub, step="HTTP probe"):
            web_urls = [r.get("url") for r in httpx_results if r.get("url")]
            if not web_urls:
                # fallback: use scheme inferred from nmap on default port
                web_urls = [f"{scheme}://{sub}/"]
            for web_url in web_urls:
                parsed_url = urlparse(web_url)
                probe_scheme = parsed_url.scheme or scheme
                probe_host = parsed_url.netloc or sub  # includes port if non-standard, e.g. host:8080
                p = probe_base(probe_scheme, probe_host, timeout)
                p["_url"] = web_url
                http_probes.append(p)
                log.info("HTTP probe on %s → status %s", web_url, p.get("status", p.get("error")))

        # primary probe = first successful one (used for CMS/WAF/TLS detection)
        probe = next((p for p in http_probes if not p.get("error")), http_probes[0] if http_probes else {"error": "no web services"})
        res["http_probe"] = probe
        res["http_probes_all"] = http_probes

        headers = probe.get("headers", {})
        html_snip = probe.get("html_snippet", "")

        # 3) CMS detect
        res["cms"] = detect_cms(headers, html_snip)
        
        if res["cms"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("Detected CMS/Tech for %s: %s", sub, res["cms"])
        else:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("No CMS detected for %s", sub)


        # 4) WAF detect (heuristics)
        res["waf"] = detect_waf(headers, html_snip)
        if res["waf"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("Detected WAF for %s: %s", sub, res["waf"])

        # 5) TLS audit of the first HTTPS service
        https = [urlparse(r["url"]).port or 443 for r in httpx_results if str(r.get("url")).startswith("https://")]
        if scheme == "https" or https:
            res["tls"] = tls_audit(sub, 443 if scheme == "https" else https[0])
        else:
            res["tls"] = {}

        if res["tls"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("TLS detected on %s - protocol: %s",
                    sub,
                    res["tls"].get("protocol"))

        # Security headers analysis
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        with step_timer(f"Security headers ({sub})", host=sub, step="Security headers"):
            res["security_headers"] = analyze_security_headers(headers)
        missing_h = [m["short"] for m in res["security_headers"].get("missing", [])]
        if missing_h:
            log.info("Missing security headers on %s: %s", sub, missing_h)

        # Cookie security audit
        with step_timer(f"Cookie audit ({sub})", host=sub, step="Cookies"):
            res["cookies"] = analyze_cookies(headers)
        if res["cookies"]:
            log.info("Insecure cookies on %s: %d", sub, len(res["cookies"]))

        # robots.txt / sitemap (seed URLs discovery)
        res["robots_sitemap"] = {}
        seed_urls = []
        if httpx_results:
            primary_web_url = web_urls[0] if web_urls else f"{scheme}://{sub}/"
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"robots.txt / sitemap ({sub})", host=sub, step="robots.txt / sitemap"):
                robots_data = get_seed_urls(primary_web_url, timeout)
            res["robots_sitemap"] = robots_data
            seed_urls = robots_data.get("seed_urls", [])
            if seed_urls:
                log.info("robots.txt/sitemap seeded %d URLs on %s", len(seed_urls), sub)

        # 6) Crawl pages — on all web ports found by httpx, seeded with robots/sitemap
        pages = []
        accounts = []  # (account, pages it gave access to)
        res["web_files"], res["not_visited"] = [], []
        scripts = {}
        inputs = {None: {"targets": [], "routes": []}}  # what the scripts add to test, by account
        if do_crawl:
            listed = [normalize(url) for url in scope.pages(sub)]
            crawl_targets = [
                p.get("final_url") or p.get("_url")
                for p in http_probes
                if not p.get("error") and (p.get("final_url") or p.get("_url"))
            ]
            if not crawl_targets and not probe.get("error"):
                crawl_targets = [probe.get("final_url") or f"{scheme}://{sub}/"]
            # A listed page can be on a port that no tool recognised as a website
            sites = {urlparse(normalize(url)).netloc for url in crawl_targets}
            for url in listed:
                if urlparse(url).netloc not in sites:
                    sites.add(urlparse(url).netloc)
                    crawl_targets.append(url)
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"Crawling ({sub})", host=sub, step="Crawling"):
                in_sitemap = set(res["robots_sitemap"].get("sitemap_urls", []))
                seeds = {url: "scope" for url in listed}
                for url in seed_urls:
                    seeds.setdefault(url, "sitemap" if url in in_sitemap else "robots.txt")
                seen = set()
                # The same site often answers on its default port with and without the number
                for crawl_url in dict.fromkeys(map(normalize, crawl_targets)):
                    log.info("Crawling %s ...", crawl_url)
                    site = crawl_site(crawl_url, depth=crawl_depth, max_pages=max_pages, timeout=timeout,
                                      seeds=seeds, seen=seen, skip=scope.excludes_url)
                    pages.extend(site["pages"])
                    res["web_files"].extend(site["files"])
                    res["not_visited"].extend(site["not_visited"])

            def ask_scripts(reached, starts, account=None) -> int:
                """Read the scripts of these pages, then ask for the addresses that only they know. How many more answered."""
                scripts.update(load_scripts(reached, timeout))
                known = {entry["url"] for entry in [*pages, *res["web_files"], *reached]}
                asked = {target["url"] for target in inputs[None]["targets"]}
                mine, before = inputs.setdefault(account, {"targets": [], "routes": []}), len(known)
                label = {"login": account.login} if account else {}
                for start in starts:
                    own = {url: text for url, text in scripts.items() if urlparse(url).netloc == urlparse(start).netloc}
                    if not own:
                        continue
                    found = explore(start, own, timeout, known=known, skip=scope.excludes_url)
                    reached.extend({**page, **label} for page in found["pages"])
                    res["web_files"].extend({**file, **label} for file in found["files"])
                    known.update(entry["url"] for entry in found["pages"] + found["files"])
                    mine["targets"] += [target for target in found["targets"] if target["url"] not in asked]
                    mine["routes"] += found["routes"]
                return len(known) - before

            if pages:
                with step_timer(f"Addresses in scripts ({sub})", host=sub, step="Addresses in scripts"):
                    more = ask_scripts(pages, {urlparse(page["url"]).netloc: page["url"] for page in reversed(pages)}.values())
                    log.info("Scripts of %s: %d more addresses", sub, more)

            for credential in scope.data["credentials"]:
                account = Account(credential)
                if account.host != sub:
                    continue
                scope.accounts.append(account)
                with step_timer(f"Signed in as {account.login} ({sub})", host=sub, step="Signed-in pages") as account_step:
                    if not account.sign_in(timeout):
                        log.warning("Could not sign in as %s on %s: %s", account.login, account.url, account.reason)
                        account_step.partial(f"{account.login} could not sign in: {account.reason}")
                        continue
                    known = {(p["url"], p["status"], p["title"]) for p in pages}
                    with signed_in(account):
                        site = crawl_site(
                            account.start, depth=crawl_depth, max_pages=max_pages, timeout=timeout, seeds=dict.fromkeys(listed, "scope"),
                            skip=lambda url: scope.excludes_url(url) or risky(url) and url not in listed)
                    private = [{**p, "login": account.login} for p in site["pages"] if (p["url"], p["status"], p["title"]) not in known]
                    accounts.append((account, private))
                    res["web_files"].extend(site["files"])
                    res["not_visited"].extend(site["not_visited"])
                    with signed_in(account):
                        more = ask_scripts(private, [account.start], account)
                    # The page can be the same for all, and still show other data: an address that only answers to the account proves it
                    if account.doubt and more:
                        account.doubt = None
                    if account.doubt:
                        account_step.partial(f"{account.login}: {account.doubt}")
                    log.info("Signed in as %s on %s: %d more pages", account.login, sub, len(private))

        res["pages"] = pages + [page for _, private in accounts for page in private]

        def with_accounts(check):
            """Run check(pages, account) on the public pages, then on those of each account with its session."""
            found = []
            for account, reached in [(None, pages), *accounts]:
                if reached or any(inputs[account].values()):
                    with signed_in(account):
                        found += check(reached, account)
            return found

        log.info("Crawl finished on %s - %d pages found",
            sub,
            len(res["pages"]))

        site_watch.settle()

        # 7) Passive login form detection (only if we crawled)
        if pages:
            from core.form_analyzer import detect_login_forms
            res["login_forms"] = detect_login_forms(pages, timeout=timeout)
        else:
            res["login_forms"] = []

        if res["login_forms"]:
            log.info("Login forms detected on %s: %d",
                    sub,
                    len(res["login_forms"]))

        # 7b) XSS scan (reflected) on crawled pages
        res["xss_findings"] = []
        if do_xss and res["pages"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"XSS scan ({sub})", host=sub, step="XSS scan"):
                # With an account, a form can change data or send something
                xss = with_accounts(lambda reached, account: scan_xss(
                    reached, timeout=timeout, forms=not account and not scope.forbids("forms")))
            res["xss_findings"] = xss
            if xss:
                log.info("XSS findings on %s → %d potential reflected XSS", sub, len(xss))
            else:
                log.info("No reflected XSS found on %s", sub)
        elif not res["pages"]:
            log.info("XSS scan skipped for %s — no crawled pages", sub)

        # 7c) SQL injection scan (SQLmap) on crawled pages
        res["sqli_findings"] = []
        if do_sqli and res["pages"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"SQLi scan ({sub})", host=sub, step="SQLi scan") as sqli_step, tempfile.TemporaryDirectory() as tmp:
                arguments = ["--ignore-redirects"] if scope.exclusions else []
                if scope.database():
                    arguments += ["--dbms", scope.database()]

                def inject(reached, account):
                    session, out = [], base_dir
                    if account:
                        # The session (cookies or a Basic password) and sqlmap's own files stay out of the results
                        out = Path(tmp)
                        session = account.sqlmap_args(Path(tmp) / "cookies.txt")
                    common = {"output_dir": out, "timeout": timeout, "extra_args": [*arguments, *session],
                              "gentle": bool(account) or gentle or scope.forbids("fuzz"), "problem": sqli_step.partial}
                    return scan_sqli(reached, forms=not account and not scope.forbids("forms"), **common) + \
                        scan_sqli(inputs[account]["targets"][:MAX_SCRIPT_TARGETS], forms=False, **common)
                sqli = with_accounts(inject)
            res["sqli_findings"] = sqli
            site_watch.settle()
            if sqli:
                log.info("SQLi findings on %s → %d injection(s) confirmed", sub, len(sqli))
            else:
                log.info("No SQL injection found on %s", sub)
        elif not res["pages"]:
            log.info("SQLi scan skipped for %s — no crawled pages", sub)

        # 7d) CORS misconfiguration checks
        res["cors_findings"] = []
        if pages:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"CORS check ({sub})", host=sub, step="CORS check"):
                res["cors_findings"] = run_cors_checks(pages, timeout=timeout)
            if res["cors_findings"]:
                log.info("CORS misconfig on %s → %d findings", sub, len(res["cors_findings"]))

        # 7e) HTTP dangerous methods
        res["http_methods"] = []
        if pages:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"HTTP methods ({sub})", host=sub, step="HTTP methods"):
                res["http_methods"] = run_http_method_tests(pages, timeout=timeout)
            if res["http_methods"]:
                log.info("Dangerous HTTP methods on %s → %d", sub, len(res["http_methods"]))

        # 7f) Open redirect scan
        res["open_redirects"] = []
        if res["pages"]:
            with step_timer(f"Open redirect ({sub})", host=sub, step="Open redirect"):
                res["open_redirects"] = with_accounts(lambda reached, account: scan_open_redirects(
                    reached + inputs[account]["targets"], timeout=timeout))
            if res["open_redirects"]:
                log.info("Open redirects on %s → %d", sub, len(res["open_redirects"]))

        # 7g-1) JWT token analysis
        res["jwt_findings"] = []
        if do_jwt and (res["pages"] or headers):
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"JWT analysis ({sub})", host=sub, step="JWT analysis"):
                res["jwt_findings"] = scan_jwt_tokens(res["pages"], headers=headers, scripts=scripts)
            if res["jwt_findings"]:
                log.info("JWT tokens found on %s → %d", sub, len(res["jwt_findings"]))

        # 7g-2) DOM XSS via Playwright
        res["dom_xss"] = []
        if do_dom_xss and res["pages"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"DOM XSS ({sub})", host=sub, step="DOM XSS"):
                res["dom_xss"] = with_accounts(lambda reached, account: scan_dom_xss(
                    reached, timeout=timeout, blocked=scope.blocked_names(), cookies=account and account.browser_cookies(),
                    auth=account and account.browser_auth(), headers=account and account.browser_headers,
                    routes=inputs[account]["routes"],
                    allowed=(lambda url: not scope.excludes_url(url)) if scope.exclusions else None))
            site_watch.settle()
            # A screen open to all is also there with an account
            res["dom_xss"] = list({finding["url"]: finding for finding in reversed(res["dom_xss"])}.values())[::-1]
            if res["dom_xss"]:
                log.info("DOM XSS findings on %s → %d", sub, len(res["dom_xss"]))

        # 7g) JavaScript secrets extraction
        res["js_secrets"] = []
        if res["pages"]:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"JS secrets ({sub})", host=sub, step="JS secrets"):
                res["js_secrets"] = scan_js_secrets(scripts)
            if res["js_secrets"]:
                log.info("JS secrets found on %s → %d", sub, len(res["js_secrets"]))

        # 7g-3) Parameter discovery via arjun
        res["param_discovery"] = []
        if do_param_discovery and httpx_results and scope.forbids("fuzz"):
            not_allowed("Param discovery", "The scope forbids mass fuzzing")
        elif do_param_discovery and httpx_results:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            param_urls = [r.get("url") for r in httpx_results[:5] if r.get("url")]
            with step_timer(f"Param discovery ({sub})", host=sub, step="Param discovery") as param_step:
                res["param_discovery"] = run_param_discovery(param_urls, timeout=120, problem=param_step.partial)
            if res["param_discovery"]:
                log.info("Params discovered on %s → %d endpoints", sub, len(res["param_discovery"]))

        # 7g-4) Cloud bucket detection
        res["cloud_buckets"] = []
        if do_cloud_buckets:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            bucket_target = sub if not is_ip(sub) else (resolved_ips[0] if resolved_ips else sub)
            with step_timer(f"Cloud bucket detection ({sub})", host=sub, step="Cloud buckets"):
                texts = {page["url"]: page.get("html") or "" for page in res["pages"]} | scripts
                texts["the headers of the site"] = "\n".join(str(p.get("headers") or "") for p in http_probes)
                texts["the DNS record of the host"] = f"https://{res['takeover'].get('cname') or ''}/"
                # The storage of the owner is not a target when the targets are listed
                res["cloud_buckets"] = run_cloud_bucket_detection(
                    bucket_target, texts, timeout=timeout, guess=not scope.limited, guessed=guessed_storage)
            if res["cloud_buckets"]:
                log.info("Cloud buckets found for %s → %d", sub, len(res["cloud_buckets"]))

        # 7h) Directory brute-force
        res["dir_bruteforce"] = []
        if do_dir_bruteforce and httpx_results and scope.forbids("fuzz"):
            not_allowed("Dir bruteforce", "The scope forbids mass fuzzing")
        elif do_dir_bruteforce and httpx_results and scope.excluded_part(sub):
            not_allowed("Dir bruteforce", "It cannot avoid the pages of this host that are out of scope")
        elif do_dir_bruteforce and httpx_results:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            dirbust_dir = base_dir / "dirbust"
            all_dirbust = []
            for httpx_r in httpx_results[:5]:  # Limit to 5 endpoints
                target_url = httpx_r.get("url", "")
                if target_url:
                    with step_timer(f"Dir bruteforce {target_url}", host=sub, step="Dir bruteforce") as dir_step:
                        hits = run_dir_bruteforce(target_url, output_dir=dirbust_dir, timeout=120,
                                                  problem=dir_step.partial, gentle=gentle)
                    all_dirbust.extend(hits)
            res["dir_bruteforce"] = all_dirbust
            if all_dirbust:
                log.info("Dir bruteforce on %s → %d paths found", sub, len(all_dirbust))

        # 7i) Screenshots
        res["screenshots"] = []
        if do_screenshot and httpx_results:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            # The browser would follow a redirect that leads out of scope
            away = {p["_url"] for p in http_probes if 300 <= (p.get("status") or 0) < 400} if scope.exclusions else set()
            screenshot_urls = [r["url"] for r in httpx_results if r.get("url") and r["url"] not in away]
            with step_timer(f"Screenshots ({sub})", host=sub, step="Screenshots") as shot_step:
                res["screenshots"] = run_screenshots(screenshot_urls, base_dir, safe_sub, problem=shot_step.partial)
            if res["screenshots"]:
                log.info("Screenshots captured for %s → %d", sub, len(res["screenshots"]))

        site_watch.settle()

        # 7i) Folders whose content is listed to anyone
        res["open_folders"] = []
        if res["pages"] or res["dir_bruteforce"]:
            with step_timer(f"Open folders ({sub})", host=sub, step="Open folders"):
                hits = [hit["url"] for hit in res["dir_bruteforce"] if hit.get("status") in (200, 301, 302)] + \
                    [url for url in seed_urls if "." not in url.rsplit("/", 1)[-1]]
                res["open_folders"] = find_open_folders(res["pages"], hits, timeout, skip=scope.excludes_url)
            if res["open_folders"]:
                log.info("Open folders on %s → %d", sub, len(res["open_folders"]))

        site_watch.settle()

        # 8) CVE lookup (NVD) from detected services
        res["cves"] = []

        if use_nvd:
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            with step_timer(f"CVE lookup {sub}", host=sub, step="CVE lookup") as cve_step:
                services = {}

                # 1️⃣ Services detected via Nmap
                nmap_s = res.get("nmap_structured", {}) or {}
                open_ports = nmap_s.get("open_ports", []) or []

                for p in open_ports:
                    product = p.get("product")
                    version = p.get("version_raw")

                    if product and product.strip().replace("?", ""):
                        name = product.lower().strip()

                        clean_version = None

                        if version:
                            # Exemple version_raw: "OpenSSH 10.0p2 Debian 1"
                            version_str = str(version)

                            # Extract the first full version including pX suffix
                            match = re.search(r"\d+\.\d+[a-zA-Z0-9\-]*", version_str)
                            if match:
                                clean_version = match.group(0)

                        services[name] = clean_version

                log.info("Detected services for CVE search: %s", services)

                # 2️⃣ Web technologies detected (CMS)
                for tech in res.get("cms", []) or []:
                    name = tech.lower().strip()

                    # Strip unnecessary prefixes
                    if ":" in name:
                        name = name.split(":", 1)[1].strip()

                    if name not in services:
                        services[name] = None

                # 3️⃣ Headers HTTP
                if isinstance(headers, dict):
                    if "Server" in headers:
                        server_val = headers["Server"].lower().strip()
                        if "/" in server_val:
                            server_val = server_val.split("/")[0]
                        services[server_val] = None
                    if "X-Powered-By" in headers:
                        services[headers["X-Powered-By"].lower()] = None

                # 4️⃣ Technologies given in the scope
                for name, version in (software or {}).items():
                    services[name] = services.get(name) or version

                # 🔎 Recherche CVE pour chaque service
                seen = set()

                for service_name, version in services.items():

                    if not service_name or service_name in seen:
                        continue

                    seen.add(service_name)

                    if version:
                        query = f"{service_name} {version}"
                    else:
                        query = service_name

                    log.info("Searching CVEs for: %s", query)

                    with yaspin(Spinners.line, text="Querying NVD API...") as spinner:
                        cve_results = lookup_nvd(query, problem=cve_step.partial)
                        spinner.ok("✔")

                    filtered = []

                    for cve in cve_results:
                        # 'description' is the full text; 'summary' is a 240-char
                        # truncated alias kept for backward compatibility.
                        description = cve.get("description") or cve.get("summary", "")

                        if version:
                            if is_version_affected(version, description):
                                cve["confirmed"] = True
                                filtered.append(cve)
                            else:
                                continue
                        else:
                            cve["confirmed"] = False
                            filtered.append(cve)

                    for cve in filtered:
                        cve["service"] = query
                    res["cves"].extend(filtered)

                add_scores(res["cves"], cve_step.partial)

        # === RISK SCORE ===
        res["risk"] = compute_risk_score(res)

        badge = risk_badge(
            res["risk"].get("level"),
            res["risk"].get("score")
        )
        
        badge = badge.replace("\x1b[32m", "").replace("\x1b[0m", "")

        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        log.info("Risk assessment for %s → %s", sub, badge)


        return res

def _host_report(data: dict) -> dict:
    """The part of a host analysis that goes into report.json."""
    return {
        "checks": data.get("checks", []),
        "scheme": data.get("scheme"),
        "resolved_ips": data.get("resolved_ips", []),
        "ip_enrichment": data.get("ip_enrichment", []),
        "tls": data.get("tls"),
        "cms": data.get("cms", []),
        "waf": data.get("waf", []),
        "http": [
            {"url": p.get("_url"), "final_url": p.get("final_url"), "status": p.get("status"),
             # Cookies hold values that a report must not spread
             "headers": {k: v for k, v in (p.get("headers") or {}).items() if k.lower() != "set-cookie"}}
            for p in data.get("http_probes_all", []) if not p.get("error")
        ],
        "pages": [{k: v for k, v in page.items() if k != "html"} for page in data.get("pages", [])],
        "web_files": data.get("web_files", []),
        "not_visited": data.get("not_visited", []),
        "login_forms": data.get("login_forms", []),
        "xss_findings": data.get("xss_findings", []),
        "sqli_findings": data.get("sqli_findings", []),
        "cves": data.get("cves", []),
        "risk": data.get("risk"),
        "httpx": data.get("httpx", []),
        "nuclei": data.get("nuclei", []),
        "masscan": data.get("masscan", {}),
        "nmap_raw": data.get("nmap_raw"),
        "nmap_structured": data.get("nmap_structured"),
        "security_headers": data.get("security_headers", {}),
        "cookies": data.get("cookies", []),
        "cors_findings": data.get("cors_findings", []),
        "dns_audit": data.get("dns_audit", {}),
        "service_checks": data.get("service_checks", {}),
        "open_folders": data.get("open_folders", []),
        "takeover": data.get("takeover", {}),
        "robots_sitemap": data.get("robots_sitemap", {}),
        "http_methods": data.get("http_methods", []),
        "open_redirects": data.get("open_redirects", []),
        "js_secrets": data.get("js_secrets", []),
        "dir_bruteforce": data.get("dir_bruteforce", []),
        "screenshots": data.get("screenshots", []),
        "shodan": data.get("shodan", {}),
        "cloud_buckets": data.get("cloud_buckets", []),
        "param_discovery": data.get("param_discovery", []),
        "theharvester": data.get("theharvester", {}),
        "jwt_findings": data.get("jwt_findings", []),
        "dom_xss": data.get("dom_xss", []),
    }


def _write_json(path: Path, data: dict):
    """Replace path in one go, so a scan stopped midway never leaves half a report."""
    text = json.dumps(data, indent=2)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    # Windows refuses to replace a file while another program reads it
    for _ in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.05)
    path.write_text(text, encoding="utf-8")
    tmp.unlink(missing_ok=True)


def file_size_mb(path):
    path = Path(path)
    
    if not path.exists():
        return 0
    
    return round(path.stat().st_size / (1024 * 1024), 2)

def _hosts_of_scope(scope: Scope, target: str, hosts: list, base_dir: Path) -> list:
    """The hosts of a scan with those of its scope, without what is excluded."""
    names, ranges, domains = scope.hosts()
    found = list(hosts)
    for domain in domains:
        if domain != target:
            with step_timer(f"Subdomains of {domain}", host=target, step="Subdomains"):
                found += [name for name in run_sublist3r(domain, out_dir=base_dir / "sublist3r" / domain) if name.endswith(f".{domain}")]
    ranges = [network for network in ranges if network != target]
    if ranges:
        found += discover_hosts(ranges, exclude=scope.excluded_networks())
    return _allowed_hosts(scope, target, found + names)


def _allowed_hosts(scope: Scope, target: str, hosts: list) -> list:
    """Without the hosts out of scope, nor those already scanned under another name."""
    kept, reached = [], set()
    for host in dict.fromkeys(hosts):
        addresses = [host] if is_ip(host) else resolve_domain_to_ips(host)
        reason = scope.why_excluded(host, addresses)
        if reason:
            scope.skipped[host] = reason
            log.warning("%s is not scanned: %s", host, reason)
            continue
        kept.append(host)
        if not is_ip(host):
            reached.update(addresses)
    again = [host for host in kept if host in reached and host != target]
    if again:
        log.info("Scanned through their name, not twice: %s", ", ".join(again))
    return [host for host in kept if host not in again]


def run_audit(target: str, *args, scope: dict | None = None, **options):
    """scope: see core/scope.py."""
    limits = Scope(scope)
    with limits.enforced():
        return _run_audit(target, *args, scope=limits, **options)


def _run_audit(target: str, threads: int, crawl_depth: int, max_pages: int, timeout: int,
              use_nvd: bool, do_crawl: bool, generate_pdf: bool, write_json: bool,
              full_scan=False, do_xss=True, do_sqli=True, output_dir=None,
              scan_rate_delay=0.0, do_dir_bruteforce=True, do_dns_audit=True,
              do_service_checks=True, do_takeover=True, do_screenshot=True,
              do_shodan=True, do_cloud_buckets=True, do_param_discovery=True,
              do_theharvester=True, do_jwt=True, do_dom_xss=True,
              shodan_api_key=None, nmap_timeout=None, nmap_concurrency=2, nmap_timeout_full=None,
              nmap_mode="auto", nmap_custom_args=None,
              enable_ai=False, ai_provider=None, ai_api_key=None, ai_model=None,
              ai_report_language="english", scope: Scope = None, before: dict = None, options: dict = None):
    """before: the report of an interrupted scan to finish. options: what to write in the report to finish this one."""

    if output_dir:
        base_dir = Path(output_dir)
    else:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        base_dir = Path("results") / f"{target}_{ts}"

    base_dir.mkdir(parents=True, exist_ok=True)

    # ── AI mode : bypass standard pipeline, let the AI drive everything ──
    if enable_ai and ai_provider and ai_api_key:
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        provider = PROVIDERS[ai_provider]
        log.info("🤖 AI mode ACTIVE — %s will drive the entire scan", provider.name)
        log.info("   Model : %s", ai_model)
        log.info("   Target: %s", target)
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        try:
            from core.tool_discovery import discover_available_tools
            from core.ai_engine import AIEngine

            available_tools = discover_available_tools()
            log.info("[AI] %d tools detected on this machine.", len(available_tools))

            engine = AIEngine(
                provider=provider,
                api_key=ai_api_key,
                model=ai_model,
                max_iterations=40,
                command_timeout=180,
                scope=scope,
            )
            ai_result = engine.run(
                target=target,
                available_tools=available_tools,
                base_dir=base_dir,
                full_scan=full_scan,
                report_language=ai_report_language,
            )

            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("🤖 AI scan complete — %d iteration(s)", ai_result.get("iterations", 0))
            log.info("📄 AI report  → %s/ai_scan/ai_report.md", base_dir)
            if ai_result.get("suggested_tools"):
                log.info("🔧 Suggested tools to install (%d):", len(ai_result["suggested_tools"]))
                for t in ai_result["suggested_tools"]:
                    log.info("   ✗ %-20s — %s", t.get("name", "?"), t.get("reason", ""))
            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

            return {"base_dir": base_dir, "json": None, "pdf": None, "ai": ai_result}

        except Exception as exc:
            log.error("[AI] AI engine failed: %s", exc)
            log.warning("[AI] Falling back to standard scan pipeline.")
            try:
                (base_dir / "ai_scan").rmdir()  # empty: the AI did nothing, this is not its scan
            except OSError:
                pass

    # ── Standard pipeline ─────────────────────────────────────────────────

    # ── Optional tool availability check (shown once at startup) ──────────
    import shutil
    _opt_tools = []
    if do_shodan:
        try:
            import shodan as _s  # noqa: F401
            import os as _os
            if not (shodan_api_key or _os.environ.get("SHODAN_API_KEY")):
                _opt_tools.append("Shodan (SHODAN_API_KEY not set — will be skipped)")
        except ImportError:
            _opt_tools.append("Shodan (package not installed: pip install shodan)")
    if do_param_discovery and not shutil.which("arjun"):
        _opt_tools.append("arjun (not found: pip install arjun)")
    if do_dom_xss:
        try:
            from playwright.sync_api import sync_playwright  # noqa: F401
        except ImportError:
            _opt_tools.append("Playwright/DOM XSS (not installed: pip install playwright && playwright install chromium)")
    if do_theharvester and not (shutil.which("theHarvester") or shutil.which("theharvester")):
        _opt_tools.append("theHarvester (not found — install from https://github.com/laramies/theHarvester)")
    if _opt_tools:
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        log.info("Optional tools not available (will be skipped):")
        for t in _opt_tools:
            log.info("  ✗ %s", t)
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    # ──────────────────────────────────────────────────────────────────────

    subs = []
    subsip = []

    domain = None

    done = before["subdomains"] if before else {}  # hosts already analysed
    if before:
        subs = [host for host in before["resume"]["hosts"] if host not in done]
        log.info("Finishing an interrupted scan: %d of %d hosts are already analysed", len(done), len(done) + len(subs))

    elif "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)

            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("Target detected as network range: %s", target)

            hosts = []

            for i, ip in enumerate(network.hosts()):
                if i >= 1024:
                    log.warning("Network too large. Limiting to first 1024 hosts.")
                    break
                hosts.append(str(ip))

            log.info("Total IPs in range: %d", len(hosts))

            log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            log.info("Starting host discovery (ping sweep)...")

            # Pass the CIDR range directly so nmap scans it in one optimised pass
            left_out = scope.excluded_networks()
            alive_hosts = discover_hosts([target], **({"exclude": left_out} if left_out else {}))

            if not alive_hosts:
                log.warning("No alive hosts detected.")
                events.emit("ended", state="no_hosts", reason=f"No host answered in {target}.")
                return

            log.info("Alive hosts detected: %d", len(alive_hosts))
            log.info("Alive IPs: %s", alive_hosts)

            subs = alive_hosts

        except Exception:
            log.error("Invalid network range: %s", target)
            events.emit("ended", state="failed", reason=f"Invalid network range: {target}")
            return

    elif is_ip(target):
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        log.info("Target is detected as IP address.")

        domain = None if scope.limited else reverse_dns_lookup(target)

        if domain:
            log.info("Reverse DNS found domain: %s", domain)

            # On inclut l'IP + le domaine
            subs = [target]

            with step_timer(f"Sublist3r enumeration on {domain}", host=target, step="Subdomains"):
                domain_subs = run_sublist3r(domain, out_dir=base_dir / "sublist3r")
            subs.extend(domain_subs)

            subs = list(set(subs))

        else:
            log.info("No reverse DNS domain found. Running scan directly on IP.")
            subsip = [target]

    else:
        log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        log.info("Target is detected as domain.")
        if scope.wildcard(target):
            with step_timer(f"Sublist3r enumeration on {target}", host=target, step="Subdomains"):
                subs = run_sublist3r(target, out_dir=base_dir / "sublist3r")
        else:
            log.info("Subdomains are not searched: the scope lists the targets.")
            subs = [target]

    if before:
        # The scope can have changed since
        allowed = _allowed_hosts(scope, target, subs) if scope.defined else subs
        subs = [host for host in before["resume"]["hosts"] if host in done or host in allowed]
    elif scope.defined:
        subs, subsip = _hosts_of_scope(scope, target, subs or subsip, base_dir), []
        if not subs:
            reason = "Every host is out of scope: " + ", ".join(scope.skipped)
            log.error(reason)
            events.emit("ended", state="failed", reason=reason)
            return

    log.info("Total targets to analyze: %d", len(subs))
    if subs:
        log.info("Subdomains found: %s", subs)
    else:
        log.info("No subdomains found for %s", ", ".join(subsip))



    report = {
        "input_target": target,
        "is_ip": is_ip(target),
        "reverse_dns": resolve_hostname(target) if is_ip(target) else None,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        # Which ports were looked at, to compare two scans
        "nmap": {"mode": nmap_mode, "args": nmap_custom_args if nmap_mode == "custom" else None},
        "subdomains": {}
    }
    def scope_report() -> dict:
        now, old = scope.report(), (before or {}).get("scope") or {}
        known = {(c.get("url"), c.get("login")): c for c in old.get("credentials") or []}
        # An account may only concern a host that was already analysed
        now["credentials"] = [known.get((c["url"], c["login"]), c) if c["state"] == "unused" else c for c in now["credentials"]]
        now["skipped"] = list({s["host"]: s for s in [*(old.get("skipped") or []), *now["skipped"]]}.values())
        return now

    if scope.defined:
        report["scope"] = scope_report()

    # Multi-thread analysis
    start_time = datetime.now()
    total_cve_found = 0

    _nmap_semaphore = threading.Semaphore(max(1, nmap_concurrency))
    if nmap_mode == "custom":
        log.info("Nmap mode: custom → nmap %s", nmap_custom_args)
    else:
        log.info("Nmap mode: %s", nmap_mode)

    targets = subs or subsip
    min_xml_size = 200 if subs else 50

    analyzed = dict(done)
    remaining = [host for host in targets if host not in done]
    for host in done:
        events.emit("host_done", host=host, ports=len((done[host].get("nmap_structured") or {}).get("open_ports") or []),
                    cves=len(done[host].get("cves") or []), risk=done[host].get("risk"))
        total_cve_found += len(done[host].get("cves") or [])
    analyzed_lock = threading.Lock()

    def save_partial_report(sub, data):
        """Keep the hosts already analysed if the scan is interrupted."""
        if not write_json:
            return
        try:
            with analyzed_lock:
                analyzed[sub] = _host_report(data)
                hosts = {t: analyzed[t] for t in targets if t in analyzed}
                _write_json(base_dir / "report.json", {**report, "partial": True, "subdomains": hosts,
                                                       "resume": {"hosts": targets, "options": options or {}},
                                                       **({"scope": scope_report()} if scope.defined else {})})
        except Exception as e:
            log.warning("Could not save the partial report: %s", e)

    guessed_storage = set()
    with ThreadPoolExecutor(max_workers=2 if scope.forbids("load") else max(2, threads)) as ex:
        _extra_kwargs = dict(
            do_dir_bruteforce=do_dir_bruteforce,
            do_dns_audit=do_dns_audit,
            do_service_checks=do_service_checks,
            do_takeover=do_takeover,
            do_screenshot=do_screenshot,
            do_shodan=do_shodan,
            do_cloud_buckets=do_cloud_buckets,
            do_param_discovery=do_param_discovery,
            do_theharvester=do_theharvester,
            do_jwt=do_jwt,
            do_dom_xss=do_dom_xss,
            shodan_api_key=shodan_api_key,
            nmap_semaphore=_nmap_semaphore,
            nmap_timeout=nmap_timeout,
            nmap_timeout_full=nmap_timeout_full,
            nmap_mode=nmap_mode,
            nmap_custom_args=nmap_custom_args,
            scope=scope,
            guessed_storage=guessed_storage,
        )
        def analyze(sub):
            try:
                data = _analyze_subdomain(sub, timeout, crawl_depth, max_pages, do_crawl, use_nvd, base_dir, full_scan, do_xss, do_sqli,
                                          software=scope.software() if sub == targets[0] else None, **_extra_kwargs)
            except Exception as e:
                events.emit("host_failed", host=sub, reason=str(e) or type(e).__name__)
                raise
            save_partial_report(sub, data)
            events.emit(
                "host_done",
                host=sub,
                ports=len((data.get("nmap_structured") or {}).get("open_ports") or []),
                cves=len(data.get("cves") or []),
                risk=data.get("risk"),
            )
            return data

        futures = []
        for s in remaining:
            futures.append(ex.submit(analyze, s))
            if scan_rate_delay > 0:
                time.sleep(scan_rate_delay)

        for sub, fut in zip(
            remaining,
            tqdm(
                futures,
                total=len(futures),
                desc="Recon Progress",
                dynamic_ncols=True,
                bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]"
            )
        ):
            try:
                data = fut.result()

                # ✅ LIVE CVE COUNTER
                cve_count = len(data.get("cves", []))
                total_cve_found += cve_count
                tqdm.write(f"🔎 CVE found for {sub}: {cve_count} (Total: {total_cve_found})")
                xss_count  = len(data.get("xss_findings", []))
                sqli_count = len(data.get("sqli_findings", []))
                if xss_count:  tqdm.write(f"⚠  XSS findings for {sub}: {xss_count}")
                if sqli_count: tqdm.write(f"💉 SQLi findings for {sub}: {sqli_count}")
                js_count = len(data.get("js_secrets", []))
                if js_count:   tqdm.write(f"🔑 JS secrets for {sub}: {js_count}")

                # ✅ Report save
                report["subdomains"][sub] = _host_report(data)

                safe_sub = sub.replace("/", "_").replace(":", "_")

                # Save raw nmap per sub
                nmap_base_dir = base_dir / "nmap"
                nmap_base_dir.mkdir(parents=True, exist_ok=True)
                with open(nmap_base_dir / f"nmap_{safe_sub}.txt", "w", encoding="utf-8") as f:
                    f.write(data.get("nmap_raw", ""))

                xml_path = data.get("nmap_xml")

                log.info("Nmap XML saved → %s", xml_path)

                if xml_path and Path(xml_path).exists() and Path(xml_path).stat().st_size > min_xml_size:

                    try:
                        parsed = parse_nmap_xml(Path(xml_path))

                        json_path = nmap_base_dir / f"nmap_{safe_sub}.json"

                        with open(json_path, "w") as jf:
                            json.dump(parsed, jf, indent=2)

                        log.info("Nmap JSON saved → %s", json_path)

                    except Exception as e:
                        log.warning("Failed to parse Nmap XML for %s: %s", sub, e)

            except Exception as e:
                tqdm.write(f"❌ Error analyzing {sub}: {e}")
                log.error("Error analyzing %s: %s", sub, e)


    report["subdomains"] = {host: {**done, **report["subdomains"]}[host] for host in targets if host in done or host in report["subdomains"]}
    if scope.defined:
        report["scope"] = scope_report()
    json_path = base_dir / "report.json"
    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    log.info("Writing JSON report → %s", json_path)
    if write_json:
        _write_json(json_path, report)
        size = file_size_mb(json_path)
        log.info("JSON written (%.2f MB)", size)


    pdf_path = base_dir / "report.pdf"
    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    log.info("Generating PDF report → %s", pdf_path)
    if generate_pdf:
        with step_timer("PDF generation"):
            save_pdf(base_dir, report)
        size = file_size_mb(pdf_path)
        log.info("PDF generated (%.2f MB)", size)

    # TIMER SUMMARY
    total_time = (datetime.now() - start_time).total_seconds()

    log.info("")
    log.info("")
    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    log.info(f"{Fore.CYAN}✔ Audit Completed{Style.RESET_ALL}")
    log.info(f"⏱ Total duration: {total_time:.2f} sec")
    if subs:
        log.info(f"🎯 Targets analyzed: {len(subs)}")
    else:
        log.info(f"🎯 Targets analyzed: {len(subsip)}")
    log.info(f"🐞 Total CVE found: {total_cve_found}")
    log.info(f"📁 Output directory: {base_dir}")
    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

    return {"base_dir": base_dir, "json": json_path, "pdf": pdf_path if generate_pdf else None, "ai": None}
