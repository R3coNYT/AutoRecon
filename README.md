<p align="center">
  <img src="docs/images/banner.png" alt="AutoRecon. Automate your pentest audits: recon, vulnerability checks and clear reports, in a desktop app or a terminal." width="100%">
</p>

Give AutoRecon a domain, an IP address or a range. It finds the hosts, their services and their web pages, looks for known vulnerabilities and common mistakes, then writes a report that says what to fix first.

Use it **in a desktop app**, **in a terminal (CLI)**, or both.

![A scan in progress in the desktop app: each host, each step with its duration, and the log](docs/images/live-scan.png)

- [The app in pictures](#-the-app-in-pictures)
- [Features](#-features)
- [CLI or desktop app?](#-cli-or-desktop-app)
- [Installation](#-installation)
- [Run AutoRecon](#-run-autorecon)
- [Use the CLI](#-use-the-cli)
- [Scope of a target](#-scope-of-a-target)
- [After the scan](#-after-the-scan)
- [AI scan](#-ai-scan)
- [What it finds, and what it misses](#what-it-finds-and-what-it-misses)
- [Update](#-update)
- [Uninstall](#-uninstall)

---

# 📸 The app in pictures

The targets, addresses and results below are invented.

| New scan | Scope of a target |
|:---:|:---:|
| ![New scan: client, target, scope, ports and checks](docs/images/new-scan.png) | ![Scope: targets, accounts, exclusions and rules](docs/images/scope.png) |
| **Results** | **Report** |
| ![Results: every scan, grouped by client, with its risk](docs/images/results.png) | ![Report: open ports, risk and checks that did not run](docs/images/report.png) |
| **Vulnerabilities and how to fix them** | **Changes since the previous scan** |
| ![Vulnerabilities of a host: how to fix one of them, and the decision about it](docs/images/vulnerabilities.png) | ![History: what is new, still there or no longer found since the previous scan](docs/images/history.png) |
| **PDF report** | **Network maps and plugins** |
| ![The PDF report read in the app, with its chapters](docs/images/pdf-report.png) | ![Plugins: network mapping, ping and your own](docs/images/plugins.png) |
| **Settings, here the AI scan** | **Tools** |
| ![Settings: choice between ChatGPT and Claude, with their key and model](docs/images/settings.png) | ![Tools: the scanning tools, their version, and a button to install the others](docs/images/tools.png) |

---

# 🔎 Features

- IP / Domain / CIDR target support
- Subdomain enumeration
- Scope of a target: pages, accounts, exclusions and forbidden tests
- Sign-in with a password, a cookie or a token, for sites with two-factor sign-in or SSO
- AI scan with ChatGPT or Claude, which keeps to the scope
- Service detection (Nmap)
- HTTP probing
- CMS / technology detection
- WAF detection
- TLS auditing
- Web crawling
- XSS, SQL injection, open redirect, open folder, JWT and CORS checks, and Nuclei templates
- Sites made of scripts (Angular, React, Vue): the addresses that only the scripts know are tested too
- CVE lookup (NVD API), those used in real attacks first (CISA, EPSS)
- Risk scoring
- JSON & PDF reporting, with how to fix each type of finding
- Checks that could not run, or not in full, are listed with the reason
- Comparison with the previous scans of a target
- Interrupted scans that can be finished later
- Findings to confirm, set aside or annotate
- Plugin system
- Results browser
- Interactive console (CLI) and desktop app

---

# 🧭 CLI or desktop app?

Both run the same scans, with the same options and settings, and make the same reports. Only the way you use them changes.

| | CLI | Desktop app |
|------|------|------|
| **Interface** | Menus in a terminal, or one command | A window with live progress, results, plugins, settings and tools |
| **Systems** | Windows, Linux, macOS | Windows, Linux (64-bit) |
| **Download** | One command | An installer, a `.deb` or an AppImage |
| **Needs first** | Git, and Python 3.10 or later | Nothing: it brings its own Python if needed |
| **Scanning tools** | The script installs them all. **Tools** shows and adds those that are missing | You choose them in the **Tools** screen |
| **Good for** | Servers, SSH, terminal users | A desktop computer |

## One shared engine

The CLI and the app are two interfaces for **one engine**, the `core/` folder. It is installed only once per computer:

```
   CLI (terminal)          Desktop app (window)
          │                         │
          └────────────┬────────────┘
                       ▼
             Shared AutoRecon engine
   core/ · plugins/ · results/ · .env (settings)
```

| System | Folder of the engine |
|------|------|
| Windows | `C:\Tools\AutoRecon` |
| Linux | `/opt/autorecon` |
| macOS (CLI only) | `~/Tools/AutoRecon` |

You can install **only the CLI, only the app, or both, in any order**:

- **The engine is never installed twice.** The second one you install uses the engine that is already there. It only updates it if it is older, and never replaces it with an older one.
- **Everything is shared.** A scan made in the CLI appears in the app, and the other way round. So do settings and plugins.
- **Your files are kept.** An update never touches your results, your `.env`, `personalize_pdf/` or the plugins you added.
- **Each one works without the other.** Removing one leaves the other working, see [Uninstall](#-uninstall).

---

# 🚀 Installation

## Install the desktop app

Download the file for your system from the [releases page](https://github.com/R3coNYT/AutoRecon/releases):

| System | File |
|------|------|
| Windows 10/11 | `AutoRecon_<version>_x64-setup.exe` |
| Ubuntu 22.04+, Debian 12+, Kali | `AutoRecon_<version>_amd64.deb` |
| Other Linux | `AutoRecon_<version>_amd64.AppImage` |

**Windows:** open the installer. Windows shows a SmartScreen warning because it is not signed: check the file with the `SHA256SUMS` of the release, then choose **More info** and **Run anyway**. The installer lets you choose the folder of the app. The engine always goes to `C:\Tools\AutoRecon`.

**Ubuntu, Debian, Kali:**

```bash
sudo apt install ./AutoRecon_*_amd64.deb
```

**Other Linux:**

```bash
chmod +x AutoRecon_*_amd64.AppImage
./AutoRecon_*_amd64.AppImage
```

On the first launch:

1. The app looks for the engine. If there is none, or if it is too old, it offers to install or update it. This takes a few minutes and needs an internet connection. On Linux, it asks for your password to create `/opt/autorecon`.
2. Open the **Tools** screen to install the scanning tools you want. Only **Nmap** is required.

## Install the CLI

### Windows

Install [Git](https://git-scm.com/download/win) and [Python](https://www.python.org/downloads/) first. Then, in PowerShell **as Administrator**:

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/R3coNYT/AutoRecon/main/install.ps1 -UseBasicParsing | iex"
```

### Linux / macOS

On macOS, install [Homebrew](https://brew.sh) first.

```bash
curl -fsSL https://raw.githubusercontent.com/R3coNYT/AutoRecon/main/AutoRecon.sh | bash
```

## Install both

Follow the two sections above, in the order you like. There is nothing else to set up.

---

# 💻 Run AutoRecon

| | CLI | Desktop app |
|------|------|------|
| **Windows** | `C:\Tools\AutoRecon\AutoRecon.bat`, in a terminal as Administrator | **AutoRecon** in the Start menu |
| **Linux** | `AutoRecon` | **AutoRecon** in the applications menu, or the AppImage file |
| **macOS** | `AutoRecon` | Not available |

---

# 🔄 Update

The engine cannot be updated while a scan is running.

**Desktop app:** download the new version from the [releases page](https://github.com/R3coNYT/AutoRecon/releases) and install it over the old one. If it needs a newer engine, it offers to update it.

**CLI:** this updates the engine, so the app gets it too.

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File C:\Tools\AutoRecon\update.ps1
```

```bash
# Linux
bash /opt/autorecon/update.sh

# macOS
bash ~/Tools/AutoRecon/update.sh
```

---

# 🧹 Uninstall

⚠️ The CLI and the app share one folder. **Do not delete it if you keep one of them.**

| You want to remove | Follow |
|------|------|
| The app, and keep the CLI | [Remove the desktop app](#remove-the-desktop-app) |
| The CLI, and keep the app | [Remove the CLI](#remove-the-cli) |
| Everything | [Remove the desktop app](#remove-the-desktop-app), then [Remove the engine](#remove-the-engine) |

## Remove the desktop app

- **Windows:** Settings → Apps → **AutoRecon** → Uninstall. If the CLI does not use the engine, the uninstaller offers to remove it too. Your results, settings and added plugins stay in `C:\Tools\AutoRecon`.
- **Ubuntu, Debian, Kali:** `sudo apt remove auto-recon`. The engine stays in `/opt/autorecon`.
- **AppImage:** delete the file. The engine stays in `/opt/autorecon`.

## Remove the CLI

This removes the command and tells the engine that only the app uses it. The engine and your results stay.

```powershell
# Windows
cd C:\Tools\AutoRecon
.\autorecon_env\Scripts\python.exe -m core.install leave --program cli
Remove-Item AutoRecon.bat
```

```bash
# Linux
cd /opt/autorecon
autorecon_env/bin/python3 -m core.install leave --program cli
sudo rm -f /usr/local/bin/AutoRecon
```

If you do not have the app, go to the next section instead.

## Remove the engine

⚠️ **This deletes your scan results, settings and plugins for good**, and neither the CLI nor the app works without it. Copy the `results` folder somewhere else first if you want to keep it.

### Windows

In PowerShell as Administrator:

```powershell
Remove-Item "C:\Tools\AutoRecon" -Recurse -Force
Remove-Item "C:\Tools\bin\httpx.exe" -Force
Remove-Item "C:\Tools\bin\nuclei.exe" -Force
Remove-Item "C:\Tools\bin\sslscan.exe" -Force
Remove-Item "C:\Tools\bin\masscan.exe" -Force
Remove-Item "C:\Tools\bin\libcrypto-1_1.dll" -Force
Remove-Item "C:\Tools\bin\libssl-1_1.dll" -Force
Remove-Item "C:\Tools\bin\pcre.dll" -Force
Remove-Item "C:\Tools\bin\masscan-ng.ilk" -Force
Remove-Item "C:\Tools\bin\masscan-ng.pdb" -Force
```

The files in `C:\Tools\bin` come from the CLI script: an error about a missing file there is harmless.

### Linux

```bash
sudo rm -f /usr/local/bin/AutoRecon /usr/local/bin/httpx /usr/local/bin/nuclei
sudo rm -rf /opt/autorecon
rm -rf ~/nuclei-templates
```

### macOS

```bash
rm -f ~/.local/bin/AutoRecon ~/.local/bin/httpx ~/.local/bin/nuclei
rm -rf ~/Tools/AutoRecon
rm -rf ~/nuclei-templates
```

Programs installed on the system, such as Nmap, Go or the packages of `apt` and `brew`, stay.

---

# 🖥 Use the CLI

Everything the app does for a scan and its settings can be done in the CLI:

| Menu of the CLI | Screen of the app | What you do there |
|------|------|------|
| **Recon on a target** | New scan | Choose a client, a target, its scope and the options, then scan |
| **Recon Results** | Results | Read a report, sort its findings, compare it with a previous scan, open its PDF and its files |
| **Plugins** | Plugins | Map a network, add the map to a report, ping, run your own plugins |
| **Tools** | Tools | See the version of each scanning tool, install those that are missing |
| **Config** | Settings | Default port scan, Shodan key, AI scan, name, logo and signature of the PDF |

## Scan from the menu

1. Choose **Recon on a target**, then a client folder, then a target: an IP address, a domain or a range such as `192.168.1.0/24`.
2. Describe its [scope](#-scope-of-a-target) if there is one.
3. Press **Enter** to start, or change the options of this scan first:

```
Options of this scan:
 ➤ Start the scan
   Ports: Auto — masscan ports, else full scan (default)
   Checks: 15 of 15
   PDF report: yes
   ⬅ Back
```

**Ctrl+C** stops the scan with every tool it started, then goes back to the menu. The hosts already analysed are kept.

## Scan with one command

For scripts and scheduled scans, run `main.py` in the folder of the engine:

```powershell
# Windows
cd C:\Tools\AutoRecon
.\autorecon_env\Scripts\python.exe main.py -t example.com --pdf --output-dir results/acme/example.com
```

```bash
# Linux. On macOS, the folder is ~/Tools/AutoRecon
cd /opt/autorecon
autorecon_env/bin/python3 main.py -t example.com --pdf --output-dir results/acme/example.com
```

With `results/<client>/<target>` as the output folder, the scan also appears in the app, and the previous scan of that target is [archived](#previous-scans) first. In a folder outside `results`, the command writes over what is there.

| Option | Effect |
|------|------|
| `--nmap-mode auto`, `full`, `top200` or `custom` | Ports of this scan. Without it, the mode of the settings |
| `--nmap-args="-sV -p 1-1000"` | Your own Nmap arguments. Keep the equals sign |
| `--scope brief.txt` | [Scope](#-scope-of-a-target) of the target |
| `--no-crawl`, `--no-xss`, `--no-sqli`… | Leaves out a check. There is one for each box of the app |
| `--pdf` | Also writes the PDF report |
| `--resume` | [Finishes an interrupted scan](#finish-an-interrupted-scan), with the options it had |
| `--threads`, `--timeout`, `--nmap-timeout`… | Speed and time limits |

`main.py --help` lists them all.

---

# 📐 Scope of a Target

Describe what was agreed with the client. The scan obeys it, and the report shows it.

- **App:** **New scan** → **Add a scope**. **Paste a brief** fills in the form from a text.
- **CLI:** answer yes to the question about the scope after you choose the target: a text editor opens. Or run `main.py` with `--scope brief.txt`.

A brief has one title per part, in English or in French, then one entry per line:

```
Targets
https://app.example.com/
https://app.example.com/admin  # login: demo / password: Example-1
203.0.113.10

Technologies
Debian 13, PostgreSQL 16.2

Out of scope
https://status.example.com/
OVH, GitHub

Forbidden
DoS, load tests, mass fuzzing
No order with someone else's email address
```

| Part | What the scan does with it |
|------|------|
| **Targets** | Only these are scanned, even pages that nothing links to. Add `*.example.com` for the subdomains |
| **Accounts** | Signs in once, then tests the pages behind the login. It sends no form there, and does not follow links that sign out, delete or send |
| **Technologies** | Looks up the known vulnerabilities of those with an exact version |
| **Out of scope** | Never contacts these names, addresses, ranges or pages, even through a link or a redirect. The name of a company is only shown in the report |
| **Forbidden** | Adapts to four rules: no denial of service, no load testing, no mass fuzzing, no form submitted. Other rules are only shown in the report: follow them yourself |

### Sites with two-factor sign-in or SSO

When the site asks for a code, or signs in through another site, AutoRecon cannot enter the password for you. Sign in with your browser, then give the session that it received:

```
Targets
https://app.example.com/home  # login: demo / cookie: session=abc123; other=def456
https://api.example.com/v1/me  # login: demo / token: eyJhbGciOi...
```

- In the app, choose **Cookie** or **Token** instead of **Password** for the account.
- A token goes in `Authorization: Bearer`. For another header, write its name: `token: X-API-Key: abc123`.
- The session only goes to the site of this account. It is checked before the scan: when it has expired, the report says so.
- Give a page that needs the session. A page that is the same for everyone cannot show that the session works.

### What to know

- Excluding one page of a scanned site turns off Nuclei and the directory search for that site, because they cannot avoid a single page.
- Scopes, with their passwords, cookies and tokens, stay in the `scopes` folder of the engine, readable by your user. They never go into a report. They only leave this computer for an [AI scan](#-ai-scan).

---

# 🗂 After the Scan

- **App:** **Results**, then a target. Its PDF, images and text files open in the app.
- **CLI:** **Recon Results**, then a target.

## Sort the findings

A scanner is sometimes wrong. For each finding, choose one, and add a note if you like:

| Decision | Effect |
|------|------|
| **Confirmed** | The report says that someone checked it |
| **False positive** | Set aside: listed apart, and no longer counted |
| **Accepted risk** | Set aside too: the problem is real, but it stays |

Decisions are kept in `review.json`, for every later scan of the target, and shown in the PDF. A finding that was set aside comes back if it becomes more serious.

## How to fix

Each type of finding says what it means, the steps to fix it, an example, and how to check the fix. This text exists in English and in French. It follows **Report language** in the settings: French for French, English for any other language.

## Previous scans

When you scan a target again, the scan before is kept in full, as a ZIP in the `backup` folder of the target. The **History** tab of the app, or **Previous scans** in the CLI, opens it as it was.

## Finish an interrupted scan

A scan that was stopped, or cut by a shutdown, keeps the hosts it had finished. The rest can be scanned later, with the same options: this saves hours on a range.

- **App:** **Finish the scan**, in the report or on the screen of the scan.
- **CLI:** choose the same client and target again, or add `--resume` to the command.

A host that was being analyzed is started again from its beginning. The scope is read again: a host excluded since is left out. A target without any finished host is simply scanned again.

## Compare two scans

A report is compared with the scan before it, or with the one you choose:

| | Meaning |
|------|------|
| **New** | It was not in the other scan. If that scan could not see it, the reason is given |
| **Still there** | Both scans found it |
| **No longer found** | This scan looked for it again and did not find it |
| **Not checked again** | This scan cannot tell: a check did not run, a page was not visited, a port was not scanned |

---

# 🤖 AI Scan

ChatGPT or Claude can run the scan instead of the standard steps. The AI chooses each command, reads its result, then writes a report.

- **App:** **Settings** → **AI scan**.
- **CLI:** **Config** → **AI settings**, or edit `.env`.

| Setting | `.env` |
|------|------|
| Turn it on | `ENABLE_AI=true` |
| AI in use, one at a time | `AI_PROVIDER=openai` or `AI_PROVIDER=claude` |
| ChatGPT | `OPENAI_API_KEY`, `OPENAI_MODEL` |
| Claude | `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` |
| Language of the report, and of [how to fix](#how-to-fix) | `AI_REPORT_LANGUAGE=english` |

- Both AIs can have a key and a model. Only the one in use receives anything during a scan.
- Once a key is saved, the list of models comes from OpenAI or Anthropic, and only holds those that the key can use.
- The commands run on your computer, in bash on Linux and macOS, in PowerShell on Windows. A scanned site can influence the choices of the AI.
- Results are sent to the company of the AI in use, and each scan is billed to your API key.
- A model can decline a security question. The API of Claude then lets another Claude model answer when it can. If the AI cannot go on, the standard scan runs.

## AI scan with a scope

When the target has a scope, the AI respects it:

- It receives the scope in its brief: the targets, what is out of scope, the forbidden rules, the technologies and the accounts.
- Every command it proposes is checked before it runs. A command that names a host out of scope, a host that is not a target, or a forbidden tool (denial of service, load testing, mass fuzzing) is refused, and the reason is sent back to the AI so it adapts.
- This check reads the hosts a command names: it is a strong guard, not a sandbox. A host hidden in a file or behind a variable is not seen.
- The accounts, with their passwords, cookies and tokens, are sent to the AI so it can test behind the login. They are hidden in the files the scan saves, but they do reach the AI company.

---

# 🔬 Recon Pipeline

For each discovered host / subdomain, AutoRecon performs the following analysis:

## Target processing

- IP / domain validation
- Reverse DNS lookup (if IP)
- Subdomain enumeration

---

## Network Analysis

### Host discovery

Identify reachable hosts.

### Nmap scan

- Open ports detection
- Service detection
- Version fingerprinting
- HTTP / HTTPS inference

---

## Web Analysis

If a web service is detected:

### HTTP probing

- Headers analysis
- HTML snippet analysis
- Web technology hints

### CMS detection

Detect technologies such as:

- WordPress
- Joomla
- common web frameworks

### WAF detection

Heuristic detection based on:

- HTTP headers
- response behavior

### TLS audit

If HTTPS is detected:

- TLS protocol version
- certificate information

---

## Web Crawling

Optional crawling allows:

- page discovery
- login form detection
- application surface analysis

Every address found is in the report, with its status, its title and how it was found: a link, the sitemap, `robots.txt`, a script or the directory search.

A site made with Angular, React or Vue has almost no link in its pages. AutoRecon reads its scripts, then asks for the addresses they contain, except those whose name says that they change something. It tests their parameters, and the screens that only exist in the browser.

---

## Vulnerability Detection

### Web checks

| Looks for | How |
|------|------|
| Known vulnerabilities and exposed files | Nuclei templates |
| SQL injection | sqlmap. The first 15 pages with parameters are tested thoroughly, the others faster |
| Script injection (XSS) | In the answers of the site, and in a real browser for what its scripts do. This uses the Chromium of Playwright, or else Chrome or Edge |
| Open folders | Folders that list their files to anyone |
| Hidden pages and parameters | Directory search and parameter discovery |
| Weak settings | Security headers, cookies, CORS, HTTP methods, open redirects, JWT |
| Secrets | Keys and passwords left in the scripts |

Under a scope, the tests it forbids are left out.

### Checks that did not run in full

A check that could not work must not look like a clean result. The report lists those that did not run, failed or were cut short, with the reason: a missing tool, a time limit, or a site that stopped answering meanwhile. When two scans are compared, their findings are **Not checked again** instead of **No longer found**.

### CVE lookup

AutoRecon queries the **NVD API** using:

- detected services
- software versions
- web technologies

The tool then attempts to verify if detected versions are affected.

The CVEs are sorted by real danger: first those used in real attacks (list of the **CISA**), then those likely to be attacked within 30 days (**EPSS** score of FIRST), then by severity. A confirmed CVE that is used in attacks, or likely to be, counts as high at least. Only the numbers of the CVEs are sent to FIRST.

### What it finds, and what it misses

AutoRecon is measured on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), a site made vulnerable on purpose. The last scan found **7 of 11** known problems, with no wrong finding.

- **The result changes from one scan to the next.** An SQL injection of this site was found in only 1 of the last 3 scans.
- **Some problems need a person:** reading the data of someone else, or buying a negative quantity, for example.

So a clean report does not prove that a site is safe. [docs/DETECTION.md](docs/DETECTION.md) lists what was found, what was missed and why.

---

# 📊 Risk Scoring

Each analyzed host receives a risk score based on:

- exposed services
- discovered vulnerabilities
- TLS configuration
- web application exposure
- login form detection

Risk levels:

| Level | Meaning |
|------|------|
| 🔴 HIGH | Critical exposure |
| 🟡 MEDIUM | Moderate risk |
| 🟢 LOW | Limited risk |
| 🟣 POTENTIAL | Possible issues |

---

# 📁 Results

Results are stored inside:

```
results/
```

AutoRecon organizes scans by:

```
results/
 ├── client_name/
 │   ├── target_name/
 │   │   ├── report.json     the full report
 │   │   ├── report.pdf      if you asked for it
 │   │   ├── review.json     your decisions about the findings
 │   │   ├── backup/         the previous scans, one ZIP each
 │   │   └── scan data       files of each tool, screenshots, logs
```

Reports generated:

- JSON report → full structured data
- PDF report → summary, what to fix first, findings with their fix, then for each host its ports, pages found, screenshots, certificate, DNS and the checks that did not run

---

# 📂 Recon Results Browser

From the main menu you can select:

```
Recon Results
```

This allows you to:

- read the summary of a report in the terminal: hosts, what to fix first, checks that did not run
- [sort the findings](#sort-the-findings) and read [how to fix them](#how-to-fix)
- [compare two scans](#compare-two-scans) of a target
- open [previous scans](#previous-scans), PDF reports and result folders

---

# 🔌 Plugin System

AutoRecon includes a plugin architecture located in:

```
plugins/
```

Each plugin contains:

```
plugin_name/
 ├── manifest.json
 └── plugin_script.py
```

Plugins can be launched from the **Plugins menu** in the console.

To run a plugin from the desktop app too, describe its form in `manifest.json` and add a `run_app` method to its class:

```json
"app": {
  "action": "Ping",
  "fields": [{ "name": "target", "label": "Host", "type": "target", "placeholder": "example.com" }]
}
```

```python
def run_app(self, values, log):
    log(f"Pinging {values['target']}")   # shown live; raise an exception to report a failure
```

A field of type `target` only accepts an IP address, a domain or a range. Any other type is free text.

Example included plugins:

- mapping → network visualization
- ping → host reachability testing

---

# 🧠 Architecture Overview

```
User
 │
 ├── CLI (AutoRecon.py) ──────┐
 └── Desktop app (app/) ──────┤
                              ▼
AutoRecon engine (core/, one per computer)
 │
 ├── Recon Engine
 │     ├── Host discovery
 │     ├── Nmap scanning
 │     ├── HTTP probing
 │     ├── CMS detection
 │     ├── WAF detection
 │     ├── TLS auditing
 │     ├── Crawling, and addresses found in scripts
 │     ├── Web checks (Nuclei, SQL injection, XSS, open folders...)
 │     └── CVE lookup (NVD), sorted with CISA and EPSS
 │
 ├── Reporting
 │     ├── JSON report
 │     ├── PDF report
 │     └── Review: decisions, how to fix, comparison
 │
 └── Plugin System
```

---

# ⚙️ Technologies Used

- Python
- Nmap
- Sublist3r
- Nuclei and sqlmap
- NVD API, CISA list of exploited vulnerabilities, EPSS
- Rich (CLI interface)
- Questionary (interactive prompts)
- Tauri, Rust and React (desktop app)

---

# 🛠 Development

- `core/`: the engine, used by the CLI and the app. **Raise `core/VERSION` whenever the engine changes**: this is how the app knows that an installed engine is too old.
- `app/`: the desktop app (Tauri, Rust and React).
- [docs/ROADMAP.md](docs/ROADMAP.md): what each version brought, and the ideas for the next ones.

```bash
pip install -r requirements-dev.txt && python -m pytest    # engine
cd app && npm ci && npm test                               # interface
cd app/src-tauri && cargo test                             # shell, after "npm run build"
cd app && npx tauri dev                                    # app, with the engine of this folder
python tests/detection/measure.py --write                  # what a scan detects on a vulnerable site. Needs Docker, 20 minutes
```

To release the app, set its version in `app/src-tauri/Cargo.toml` and push the matching tag, such as `app-v0.1.0`. GitHub Actions tests it, makes the packages and prepares a draft release to publish by hand.

---

# 🔐 Disclaimer

This tool is intended for:

- Authorized penetration testing
- Security audits
- Educational purposes
- Red team training labs

⚠️ **Do not use this tool against systems without proper authorization.**

---

# 📄 License

AutoRecon is released under the [MIT License](LICENSE). The scanning tools it uses, such as Nmap, have their own licenses.
