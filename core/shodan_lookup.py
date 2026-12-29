"""
What Shodan already knows about an address.

With a key, the full record. The free plan only opens some addresses, and refuses the others with
"Requires membership or higher to access": InternetDB, the public database of Shodan, is then used,
as it is without a key. It gives the ports, names, tags and CVEs, but no banner.
"""
import logging
import os

import requests

log = logging.getLogger("recon-audit")

try:
    import shodan as shodan_lib
except ImportError:
    shodan_lib = None

INTERNETDB = "https://internetdb.shodan.io/"


def _full(api, ip: str) -> dict:
    host = api.host(ip)
    return {
        "hostnames": host.get("hostnames", []), "org": host.get("org", ""), "isp": host.get("isp", ""),
        "country": host.get("country_name", ""), "city": host.get("city", ""), "open_ports": host.get("ports", []),
        # A list or a dictionary, depending on the plan
        "vulns": list(host.get("vulns") or []), "tags": host.get("tags", []),
        "banners": [{"port": item["port"], "banner": item.get("data", "").strip()[:200]}
                    for item in host.get("data", []) if item.get("port")],
        "os": host.get("os", ""), "last_update": host.get("last_update", ""), "source": "shodan", "error": None,
    }


def _public(ip: str, timeout: int) -> dict | None:
    """The entry of InternetDB, or None when it has nothing about this address."""
    answer = requests.get(INTERNETDB + ip, timeout=timeout, headers={"User-Agent": "ReconAudit/1.0"})
    if answer.status_code == 404:
        return None
    answer.raise_for_status()
    data = answer.json()
    return {"hostnames": data.get("hostnames", []), "open_ports": data.get("ports", []), "vulns": data.get("vulns", []),
            "tags": data.get("tags", []), "banners": [], "source": "internetdb", "error": None}


def _why(error: str) -> str:
    """The refusals of Shodan, in words that say what to do."""
    text = error.lower()
    if "membership" in text or "access denied" in text or "403" in text:
        return "The plan of your Shodan key does not cover this address (a paid membership is needed)"
    if "invalid api key" in text or "401" in text:
        return "Shodan refused the API key: check it in the settings"
    return f"Shodan answered: {error}"


def run_shodan_lookup(ips: list[str], api_key: str | None = None, timeout: int = 10, problem=None) -> dict:
    """Returns {ip: record}. problem(reason) is called when the full record could not be read."""
    problem = problem or (lambda reason: None)
    key = api_key or os.environ.get("SHODAN_API_KEY", "")
    api = shodan_lib.Shodan(key) if shodan_lib and key else None
    results = {}
    for ip in ips:
        reason = None
        if api:
            try:
                results[ip] = _full(api, ip)
                continue
            except Exception as e:
                if "no information available" in str(e).lower():
                    log.info("Shodan knows nothing about %s", ip)
                    continue
                reason = _why(str(e))
                log.warning("Shodan lookup of %s: %s", ip, reason)
        try:
            record = _public(ip, timeout)
        except (requests.RequestException, ValueError) as e:
            log.warning("InternetDB lookup of %s failed: %s", ip, e)
            problem(f"{reason or 'No API key'}. The public database of Shodan did not answer either")
            results[ip] = {"error": reason or str(e)}
            continue
        if record:
            results[ip] = record
        else:
            log.info("The public database of Shodan has nothing about %s", ip)
        if reason:
            problem(f"{reason}. Its public database was used instead"
                    + ("" if record else ", and has nothing about this address"))
    return results
