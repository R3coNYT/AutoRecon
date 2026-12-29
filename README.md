# AutoRecon

⚡ **Automated reconnaissance & lightweight pentest audit tool**

AutoRecon performs fast infrastructure analysis, service fingerprinting and CVE correlation. One automated pipeline combines network scanning, web probing, vulnerability lookup and reporting.

Use it **in a terminal (CLI)**, **in a desktop app**, or both.

- [CLI or desktop app?](#-cli-or-desktop-app)
- [Installation](#-installation)
- [Run AutoRecon](#-run-autorecon)
- [Scope of a target](#-scope-of-a-target)
- [Update](#-update)
- [Uninstall](#-uninstall)

---

# 🔎 Features

- IP / Domain / CIDR target support
- Subdomain enumeration
- Scope of a target: pages, accounts, exclusions and forbidden tests
- Service detection (Nmap)
- HTTP probing
- CMS / technology detection
- WAF detection
- TLS auditing
- Web crawling
- CVE lookup (NVD API)
- Risk scoring
- JSON & PDF reporting
- Plugin system
- Results browser
- Interactive console (CLI) and desktop app

---

# 🧭 CLI or desktop app?

Both run the same scans and make the same reports. Only the way you use them changes.

| | CLI | Desktop app |
|------|------|------|
| **Interface** | Menus in a terminal | A window with live progress, results, plugins, settings and tools |
| **Systems** | Windows, Linux, macOS | Windows, Linux (64-bit) |
| **Download** | One command | An installer, a `.deb` or an AppImage |
| **Needs first** | Git, and Python 3.10 or later | Nothing: it brings its own Python if needed |
| **Scanning tools** | The script installs them all | You choose them in the **Tools** screen |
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

# 🖥 AutoRecon Console (CLI)

When launched, the CLI displays a menu:

```
Recon on a target
Recon Results
Plugins
Config
Exit
```

The app has the same functions, as screens: **New scan**, **Results**, **Plugins**, **Settings** and **Tools**.

---

# 🎯 Recon on a Target

When selecting **Recon on a target**, the tool will:

- Ask you to choose or create a **client folder**
- Let you select an existing target or add a new one
- Ask for the target:

```
IP
Domain
CIDR network (example: 192.168.1.0/24)
```

Example:

```
example.com
192.168.1.10
10.0.0.0/24
```

Then AutoRecon asks whether to perform:

```
Full Nmap scan (all ports)
```

If enabled, it will run:

```
nmap -p- ...
```

Otherwise it performs a faster standard scan.

The scan pipeline is then launched automatically.

---

# 📐 Scope of a Target

Describe what was agreed with the client. The scan obeys it, and the report shows it.

- **App:** **New scan** → **Add a scope**. **Paste a brief** fills in the form from a text.
- **CLI:** answer yes to the question about the scope after you choose the target, or run `main.py` with `--scope brief.txt`.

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

- Excluding one page of a scanned site turns off Nuclei and the directory search for that site, because they cannot avoid a single page.
- Scopes and their passwords stay in the `scopes` folder of the engine, readable by your user. They never go into a report.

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
- The accounts, passwords included, are sent to the AI so it can test behind the login. Passwords are hidden in the files the scan saves, but they do reach the AI company.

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

Every address found is in the report, with its status, its title and how it was found: a link, the sitemap, `robots.txt` or the directory search.

---

## Vulnerability Detection

### CVE lookup

AutoRecon queries the **NVD API** using:

- detected services
- software versions
- web technologies

The tool then attempts to verify if detected versions are affected.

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
 │   │   ├── report.json
 │   │   ├── report.pdf
 │   │   ├── nmap_*.txt
 │   │   └── scan data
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

- browse previous scans
- open report folders
- review past recon data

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
 │     ├── Crawling
 │     └── CVE lookup
 │
 ├── Reporting
 │     ├── JSON report
 │     └── PDF report
 │
 └── Plugin System
```

---

# ⚙️ Technologies Used

- Python
- Nmap
- Sublist3r
- NVD API
- Rich (CLI interface)
- Questionary (interactive prompts)
- Tauri, Rust and React (desktop app)

---

# 🛠 Development

- `core/`: the engine, used by the CLI and the app. **Raise `core/VERSION` whenever the engine changes**: this is how the app knows that an installed engine is too old.
- `app/`: the desktop app (Tauri, Rust and React).

```bash
pip install -r requirements-dev.txt && python -m pytest    # engine
cd app && npm ci && npm test                               # interface
cd app/src-tauri && cargo test                             # shell, after "npm run build"
cd app && npx tauri dev                                    # app, with the engine of this folder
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
