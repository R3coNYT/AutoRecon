"""Stand-ins for the scan tools and the network. No test may reach a real target."""
import core.form_analyzer
import core.orchestrator as orchestrator
import core.site_watch
import core.utils_timer

NMAP_TEXT = """Nmap scan report for {host}
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.2p1
80/tcp open  http    Apache httpd 2.4.49
Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds
"""


def nmap(host, output_dir, **_):
    output_dir.mkdir(parents=True, exist_ok=True)
    xml = output_dir / f"nmap_{host}.xml"
    xml.write_text('<?xml version="1.0"?><nmaprun>' + " " * 300 + "</nmaprun>", encoding="utf-8")
    return NMAP_TEXT.format(host=host), xml


def sublist3r(target, out_dir):
    return [target, f"www.{target}"]


def install(patch):
    returns = {
        "reverse_dns_lookup": None,
        "resolve_hostname": None,
        "resolve_domain_to_ips": ["203.0.113.10"],
        "rdap_ip_lookup": {},
        "geo_ip_api": {},
        "run_theharvester": {},
        "run_dns_audit": {},
        "check_subdomain_takeover": {},
        "run_masscan": {"203.0.113.10": [22, 80]},
        "run_service_checks": {},
        "run_shodan_lookup": {},
        "run_httpx": [{"url": "http://203.0.113.10:80"}],
        "run_nuclei": [],
        "probe_base": {"status": 200, "headers": {"Server": "Apache"}, "html_snippet": ""},
        "tls_audit": {},
        "get_seed_urls": {},
        "crawl_site": {"pages": [], "files": [], "not_visited": []},
        "run_cloud_bucket_detection": [],
        "run_param_discovery": [],
        "run_dir_bruteforce": [],
        "run_screenshots": [],
        "lookup_nvd": [],
    }
    for name, value in returns.items():
        patch(orchestrator, name, lambda *a, _value=value, **k: _value)
    patch(orchestrator, "discover_hosts", lambda ranges: ["192.0.2.1", "192.0.2.2"])
    patch(orchestrator, "run_sublist3r", sublist3r)
    patch(orchestrator, "nmap_service_scan", nmap)
    patch(core.site_watch, "answers", lambda url, timeout: True)
    # The result must not depend on what this computer has
    patch(core.utils_timer, "missing_tool", lambda step: None)
    patch(core.form_analyzer, "detect_login_forms", lambda *a, **k: [])
