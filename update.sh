#!/usr/bin/env bash
# ==============================================================================
#  AutoRecon — Update Script (Linux / macOS)
#
#  Pulls the latest AutoRecon code from GitHub while preserving:
#    • All scan results          (results/)
#    • Mapping plugin results    (plugins/mapping/results/)
#    • Ping plugin results, if any (plugins/ping/results/)
#    • Any user-created plugins  (plugins/<anything not official>/)
#    • Your PDF personalisation  (personalize_pdf/name.txt)
#
#  Only code files, core modules, wordlists and official plugin
#  scripts are updated.  No data is ever deleted or overwritten.
# ==============================================================================

set -Eeuo pipefail

# ── Colour helpers ─────────────────────────────────────────────────────────────

COLOR_RED="\033[1;31m"
COLOR_GREEN="\033[1;32m"
COLOR_YELLOW="\033[1;33m"
COLOR_CYAN="\033[1;36m"
COLOR_GRAY="\033[0;37m"
COLOR_RESET="\033[0m"

log()  { echo -e "${COLOR_CYAN}[+]${COLOR_RESET} $*"; }
ok()   { echo -e "${COLOR_GREEN}[✓]${COLOR_RESET} $*"; }
warn() { echo -e "${COLOR_YELLOW}[!]${COLOR_RESET} $*"; }
err()  { echo -e "${COLOR_RED}[✗]${COLOR_RESET} $*" >&2; }
info() { echo -e "${COLOR_GRAY}[i]${COLOR_RESET} $*"; }

# ── Error trap ─────────────────────────────────────────────────────────────────

cleanup_on_error() {
    err "Update failed at line $1."
    err "Your results and user plugins have NOT been modified."
    exit 1
}
trap 'cleanup_on_error $LINENO' ERR

# ── Official plugins shipped with AutoRecon ────────────────────────────────────
# Only these are updated from the remote repo.
# Any other folder found under plugins/ is treated as a user plugin and left alone.

OFFICIAL_PLUGINS=("mapping" "ping")

# ── Platform detection ─────────────────────────────────────────────────────────

detect_platform() {
    case "$(uname -s)" in
        Linux)  PLATFORM="linux"  ;;
        Darwin) PLATFORM="macos"  ;;
        *)
            err "Unsupported platform: $(uname -s)"
            exit 1
            ;;
    esac
}

# ── Locate install directory ───────────────────────────────────────────────────

# The desktop app installs the same engine without git
is_engine() {
    [ -f "$1/AutoRecon.py" ] && { [ -d "$1/.git" ] || [ -f "$1/core/orchestrator.py" ]; }
}

find_install_dir() {
    # 1) Script's own directory
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if is_engine "$script_dir"; then
        INSTALL_DIR="$script_dir"
        return
    fi

    # 2) Platform-specific default paths
    local defaults=()
    if [ "$PLATFORM" = "linux" ]; then
        defaults=("/opt/autorecon" "$HOME/autorecon")
    else
        defaults=("$HOME/Tools/AutoRecon" "$HOME/autorecon")
    fi

    for d in "${defaults[@]}"; do
        if is_engine "$d"; then
            INSTALL_DIR="$d"
            return
        fi
    done

    err "Could not locate the AutoRecon install directory."
    err "Run this script from inside the install directory, or install first with AutoRecon.sh"
    exit 1
}

# ── Verify prerequisites ───────────────────────────────────────────────────────

assert_git() {
    if ! command -v git &>/dev/null; then
        err "git is not installed or not in PATH."
        if [ "$PLATFORM" = "linux" ]; then
            err "Install it with:  sudo apt install git   (or your distro's package manager)"
        else
            err "Install it with:  brew install git"
        fi
        exit 1
    fi
}

# ── Engine shared with the desktop app ────────────────────────────────────────

assert_idle() {
    local python="$INSTALL_DIR/autorecon_env/bin/python3"
    if [ -f "$INSTALL_DIR/core/install.py" ] && [ -x "$python" ]; then
        (cd "$INSTALL_DIR" && "$python" -m core.install idle) || exit 1
    fi
}

connect_repository() {
    if [ -d "$INSTALL_DIR/.git" ]; then return; fi
    info "Engine installed by the desktop app — connecting it to GitHub"
    git -C "$INSTALL_DIR" init -q
    git -C "$INSTALL_DIR" symbolic-ref HEAD refs/heads/main
    git -C "$INSTALL_DIR" remote add origin "https://github.com/R3coNYT/AutoRecon.git"
}

# True when version $1 is newer than version $2
is_newer() {
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]
}

# ── Preserve / restore user customisations ────────────────────────────────────

SAVED_NAME_CONTENT=""
NAME_PATH=""
APPLIED_COMMIT=""
OLD_ENV_KEYS_FILE=""

save_user_data() {
    NAME_PATH="$INSTALL_DIR/personalize_pdf/name.txt"
    if [ -f "$NAME_PATH" ]; then
        SAVED_NAME_CONTENT="$(cat "$NAME_PATH")"
        info "Saved personalize_pdf/name.txt"
    fi

    # Snapshot keys from current .env.example BEFORE the update so we can
    # detect additions/removals when merging into .env afterwards.
    if [ -f "$INSTALL_DIR/.env.example" ]; then
        OLD_ENV_KEYS_FILE="$(mktemp)"
        grep -E '^\s*[A-Za-z_][A-Za-z0-9_]*\s*=' "$INSTALL_DIR/.env.example" \
            | sed 's/^\s*\([A-Za-z_][A-Za-z0-9_]*\)\s*=.*/\1/' > "$OLD_ENV_KEYS_FILE"
        info "Saved .env.example key list"
    fi
}

restore_user_data() {
    if [ -n "$SAVED_NAME_CONTENT" ] && [ -n "$NAME_PATH" ]; then
        # Ensure directory still exists
        mkdir -p "$(dirname "$NAME_PATH")"
        printf '%s' "$SAVED_NAME_CONTENT" > "$NAME_PATH"
        ok "Restored personalize_pdf/name.txt"
    fi
}

# ── Selective git update ───────────────────────────────────────────────────────

# Returns 0 if an update was applied, 1 if already up to date
update_code() {
    cd "$INSTALL_DIR"

    log "Fetching latest code from GitHub..."
    if ! git fetch origin main 2>/dev/null; then
        # Fallback to fetching all remotes
        if ! git fetch origin 2>/dev/null; then
            err "git fetch failed. Check your internet connection."
            exit 1
        fi
    fi

    local local_hash remote_hash
    local_hash="$(git rev-parse -q --verify HEAD || true)"  # empty when the desktop app installed the engine
    remote_hash="$(git rev-parse origin/main)"

    if [ "$local_hash" = "$remote_hash" ]; then
        ok "AutoRecon is already up to date  (commit: ${local_hash:0:7})"
        APPLIED_COMMIT="${local_hash:0:7}"
        return 1
    fi

    # The app may have installed an engine that is not on the main branch yet
    local local_version="0.0.0" remote_version
    if [ -f core/VERSION ]; then local_version="$(tr -d '[:space:]' < core/VERSION)"; fi
    remote_version="$(git show origin/main:core/VERSION 2>/dev/null | tr -d '[:space:]' || true)"
    if is_newer "$local_version" "${remote_version:-0.0.0}"; then
        ok "AutoRecon is already up to date  (engine $local_version)"
        APPLIED_COMMIT="engine $local_version"
        return 1
    fi

    local old_short="${local_hash:0:7}"
    old_short="${old_short:-installed by the app}"
    local new_short="${remote_hash:0:7}"
    log "Update available  ($old_short → $new_short) — applying..."

    # ── Root-level code files ─────────────────────────────────────────────────
    local root_files=("AutoRecon.py" "main.py" "requirements.txt" "requirements-optional.txt" "README.md" "LICENSE"
                      "AutoRecon.sh" "install.ps1" "update.ps1" "update.sh"
                      ".env.example")
    for f in "${root_files[@]}"; do
        if git cat-file -e "origin/main:$f" 2>/dev/null; then
            git checkout origin/main -- "$f" 2>/dev/null || true
        fi
    done
    ok "Root files updated"

    # ── core/ directory ───────────────────────────────────────────────────────
    if git cat-file -e "origin/main:core" 2>/dev/null; then
        git checkout origin/main -- core/ 2>/dev/null
        ok "core/ updated"
    fi

    # ── wordlists/ directory ──────────────────────────────────────────────────
    if git cat-file -e "origin/main:wordlists" 2>/dev/null; then
        git checkout origin/main -- wordlists/ 2>/dev/null
        ok "wordlists/ updated"
    fi

    # ── Official plugins (code only; results/ sub-dirs are never git-tracked) ─
    for plugin in "${OFFICIAL_PLUGINS[@]}"; do
        if git cat-file -e "origin/main:plugins/$plugin" 2>/dev/null; then
            git checkout origin/main -- "plugins/$plugin/" 2>/dev/null
            ok "Plugin '$plugin' code updated"
        fi
    done

    # ── New official plugins added to repo that don't exist locally yet ───────
    if git ls-tree --name-only "origin/main:plugins" &>/dev/null; then
        while IFS= read -r remote_plugin; do
            remote_plugin="$(echo "$remote_plugin" | tr -d '[:space:]')"
            local is_official=false
            for op in "${OFFICIAL_PLUGINS[@]}"; do
                [ "$remote_plugin" = "$op" ] && is_official=true && break
            done
            if [ "$is_official" = false ] && [ ! -d "$INSTALL_DIR/plugins/$remote_plugin" ]; then
                git checkout origin/main -- "plugins/$remote_plugin/" 2>/dev/null || true
                ok "New official plugin '$remote_plugin' installed"
            fi
        done < <(git ls-tree --name-only "origin/main:plugins" 2>/dev/null)
    fi

    if [ -z "$local_hash" ]; then git update-ref HEAD origin/main; fi

    ok "Code update complete  (commit: $new_short)"
    APPLIED_COMMIT="$new_short"
    return 0
}

# ── Report untouched user plugins ─────────────────────────────────────────────

show_user_plugins() {
    local plugins_dir="$INSTALL_DIR/plugins"
    if [ ! -d "$plugins_dir" ]; then return; fi

    for dir in "$plugins_dir"/*/; do
        [ -d "$dir" ] || continue
        local pname
        pname="$(basename "$dir")"
        local is_official=false
        for op in "${OFFICIAL_PLUGINS[@]}"; do
            [ "$pname" = "$op" ] && is_official=true && break
        done
        if [ "$is_official" = false ]; then
            info "User plugin '$pname' — left untouched"
        fi
    done
}

# ── Update Python dependencies ─────────────────────────────────────────────────

update_deps() {
    log "Updating Python dependencies..."

    # The environment of the engine may have been made by the desktop app, with its own Python
    local python="$INSTALL_DIR/autorecon_env/bin/python3"
    if [ ! -x "$python" ]; then python="$(command -v python3 || true)"; fi
    if [ -z "$python" ]; then
        warn "No Python found — skipping dependency update."
        return
    fi

    cd "$INSTALL_DIR"
    "$python" -m core.install env --program cli --upgrade
    if [ -f requirements-optional.txt ]; then
        "$INSTALL_DIR/autorecon_env/bin/python3" -m pip install -r requirements-optional.txt --upgrade --quiet ||
            warn "Optional Python packages not updated."
    fi

    # Ensure Playwright browser is installed/updated
    local python_bin
    for py_candidate in \
        "$INSTALL_DIR/autorecon_env/bin/python3" \
        "$INSTALL_DIR/autorecon_env/bin/python"; do
        if [ -f "$py_candidate" ]; then python_bin="$py_candidate"; break; fi
    done
    if [ -n "${python_bin:-}" ]; then
        "$python_bin" -m playwright install chromium 2>/dev/null || \
            warn "playwright install chromium failed (DOM XSS scanning will be skipped)"
    fi

    ok "Python dependencies updated"
}

# ── Ensure optional binary tools are present ───────────────────────────────────

update_optional_tools() {
    # Go-based tools
    if command -v go &>/dev/null; then
        for tool_spec in \
            "gowitness:github.com/sensepost/gowitness@latest" \
            "subfinder:github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" \
            "gobuster:github.com/OJ/gobuster/v3@latest"; do
            local name="${tool_spec%%:*}"
            local module="${tool_spec##*:}"
            if ! command -v "$name" &>/dev/null; then
                log "Installing $name"
                go install "$module" || warn "$name install failed (optional)"
            else
                ok "$name already installed"
            fi
        done
    else
        warn "Go not found — skipping gowitness / subfinder / gobuster check"
    fi

    # theHarvester — apt (Kali), then GitHub clone
    if ! command -v theHarvester &>/dev/null && ! command -v theharvester &>/dev/null; then
        log "Installing theHarvester"
        if [ "$PLATFORM" = "linux" ]; then
            if ${SUDO:-} apt-get install -y theharvester 2>/dev/null; then
                ok "theHarvester installed via apt"
            else
                local _th_dir="/opt/theHarvester"
                ${SUDO:-} rm -rf "$_th_dir"
                ${SUDO:-} git clone --depth 1 https://github.com/laramies/theHarvester.git "$_th_dir" && \
                    ${SUDO:-} tee /usr/local/bin/theHarvester >/dev/null <<THEOF
#!/bin/bash
exec python3 /opt/theHarvester/theHarvester.py "\$@"
THEOF
                ${SUDO:-} chmod +x /usr/local/bin/theHarvester && ok "theHarvester installed from GitHub" || \
                    warn "theHarvester not installed — clone manually: git clone https://github.com/laramies/theHarvester.git"
            fi
        else
            brew install theharvester 2>/dev/null || {
                local _th_dir="$HOME/Tools/theHarvester"
                git clone --depth 1 https://github.com/laramies/theHarvester.git "$_th_dir" && \
                    tee "$HOME/.local/bin/theHarvester" >/dev/null <<THEOF
#!/bin/bash
exec python3 $_th_dir/theHarvester.py "\$@"
THEOF
                chmod +x "$HOME/.local/bin/theHarvester" && ok "theHarvester installed from GitHub" || \
                    warn "theHarvester not installed — clone manually: git clone https://github.com/laramies/theHarvester.git"
            }
        fi
    else
        ok "theHarvester already installed"
    fi

    # ── nikto ─────────────────────────────────────────────────────────────
    if ! command -v nikto &>/dev/null; then
        log "Installing nikto"
        if [ "$PLATFORM" = "linux" ]; then
            ${SUDO:-} apt-get install -y nikto 2>/dev/null && ok "nikto installed" || warn "nikto install failed"
        else
            brew install nikto 2>/dev/null && ok "nikto installed" || warn "nikto install failed"
        fi
    else
        ok "nikto already installed"
    fi

    # ── whatweb ───────────────────────────────────────────────────────────
    if ! command -v whatweb &>/dev/null; then
        log "Installing whatweb"
        if [ "$PLATFORM" = "linux" ]; then
            ${SUDO:-} apt-get install -y whatweb 2>/dev/null && ok "whatweb installed" || warn "whatweb install failed"
        fi
    else
        ok "whatweb already installed"
    fi

    # ── wfuzz ─────────────────────────────────────────────────────────────
    if ! command -v wfuzz &>/dev/null; then
        log "Installing wfuzz"
        if [ "$PLATFORM" = "linux" ]; then
            ${SUDO:-} apt-get install -y wfuzz 2>/dev/null && ok "wfuzz installed" || warn "wfuzz install failed"
        else
            brew install wfuzz 2>/dev/null && ok "wfuzz installed" || warn "wfuzz install failed"
        fi
    else
        ok "wfuzz already installed"
    fi

    # ── smbmap ────────────────────────────────────────────────────────────
    if ! command -v smbmap &>/dev/null; then
        log "Installing smbmap"
        if [ "$PLATFORM" = "linux" ]; then
            ${SUDO:-} apt-get install -y smbmap 2>/dev/null && ok "smbmap installed" || warn "smbmap install failed"
        fi
    else
        ok "smbmap already installed"
    fi

    # ── onesixtyone ───────────────────────────────────────────────────────
    if ! command -v onesixtyone &>/dev/null; then
        log "Installing onesixtyone"
        if [ "$PLATFORM" = "linux" ]; then
            ${SUDO:-} apt-get install -y onesixtyone 2>/dev/null && ok "onesixtyone installed" || warn "onesixtyone install failed"
        fi
    else
        ok "onesixtyone already installed"
    fi

    # ── amass ─────────────────────────────────────────────────────────────
    if ! command -v amass &>/dev/null; then
        log "Installing amass"
        if [ "$PLATFORM" = "linux" ]; then
            if ${SUDO:-} apt-get install -y amass 2>/dev/null; then
                ok "amass installed via apt"
            elif command -v go &>/dev/null; then
                go install github.com/owasp-amass/amass/v4/...@master 2>/dev/null && \
                    ok "amass installed via go" || warn "amass install failed"
            else
                warn "amass install failed — run: apt install amass"
            fi
        else
            brew install amass 2>/dev/null && ok "amass installed" || warn "amass install failed"
        fi
    else
        ok "amass already installed"
    fi

    # ── enum4linux-ng ─────────────────────────────────────────────────────
    if ! command -v enum4linux-ng &>/dev/null; then
        log "Installing enum4linux-ng"
        if [ "$PLATFORM" = "linux" ]; then
            if ${SUDO:-} apt-get install -y enum4linux-ng 2>/dev/null; then
                ok "enum4linux-ng installed via apt"
            else
                local _e4l_dir="/opt/enum4linux-ng"
                ${SUDO:-} rm -rf "$_e4l_dir"
                ${SUDO:-} git clone --depth 1 https://github.com/cddmp/enum4linux-ng.git "$_e4l_dir" && \
                    ${SUDO:-} tee /usr/local/bin/enum4linux-ng >/dev/null <<E4LEOF
#!/bin/bash
exec python3 /opt/enum4linux-ng/enum4linux-ng.py "\$@"
E4LEOF
                ${SUDO:-} chmod +x /usr/local/bin/enum4linux-ng && ok "enum4linux-ng installed from GitHub" || \
                    warn "enum4linux-ng install failed"
            fi
        fi
    else
        ok "enum4linux-ng already installed"
    fi

    # ── ldapdomaindump ────────────────────────────────────────────────────
    if ! command -v ldapdomaindump &>/dev/null; then
        log "Installing ldapdomaindump"
        if [ "$PLATFORM" = "linux" ]; then
            ${SUDO:-} apt-get install -y python3-ldap3 python3-dnspython 2>/dev/null || true
            local _ldd_dir="/opt/ldapdomaindump"
            ${SUDO:-} rm -rf "$_ldd_dir"
            ${SUDO:-} git clone --depth 1 https://github.com/dirkjanm/ldapdomaindump.git "$_ldd_dir" && \
                ${SUDO:-} tee /usr/local/bin/ldapdomaindump >/dev/null <<LDDEOF
#!/bin/bash
exec python3 /opt/ldapdomaindump/ldapdomaindump/__main__.py "\$@"
LDDEOF
            ${SUDO:-} chmod +x /usr/local/bin/ldapdomaindump && ok "ldapdomaindump installed" || \
                warn "ldapdomaindump install failed"
        fi
    else
        ok "ldapdomaindump already installed"
    fi

    # ── feroxbuster ───────────────────────────────────────────────────────
    if ! command -v feroxbuster &>/dev/null; then
        log "Installing feroxbuster"
        if [ "$PLATFORM" = "linux" ]; then
            if ${SUDO:-} apt-get install -y feroxbuster 2>/dev/null; then
                ok "feroxbuster installed via apt"
            else
                local _fb_url
                _fb_url=$(curl -s https://api.github.com/repos/epi052/feroxbuster/releases/latest \
                    | grep "browser_download_url" | grep "linux-x86_64.zip" | cut -d '"' -f 4)
                if [ -n "$_fb_url" ]; then
                    curl -sL "$_fb_url" -o /tmp/feroxbuster.zip && \
                        ${SUDO:-} unzip -o /tmp/feroxbuster.zip feroxbuster -d /usr/local/bin/ && \
                        ${SUDO:-} chmod +x /usr/local/bin/feroxbuster && \
                        ok "feroxbuster installed from GitHub releases" || \
                        warn "feroxbuster install failed"
                    rm -f /tmp/feroxbuster.zip
                else
                    warn "feroxbuster: could not fetch release URL"
                fi
            fi
        else
            brew install feroxbuster 2>/dev/null && ok "feroxbuster installed" || warn "feroxbuster install failed"
        fi
    else
        ok "feroxbuster already installed"
    fi

    # ── testssl.sh ────────────────────────────────────────────────────────
    if ! command -v testssl.sh &>/dev/null && ! command -v testssl &>/dev/null; then
        log "Installing testssl.sh"
        if [ "$PLATFORM" = "linux" ]; then
            if ${SUDO:-} apt-get install -y testssl.sh 2>/dev/null; then
                ok "testssl.sh installed via apt"
            else
                local _ts_dir="/opt/testssl.sh"
                ${SUDO:-} rm -rf "$_ts_dir"
                ${SUDO:-} git clone --depth 1 https://github.com/drwetter/testssl.sh.git "$_ts_dir" && \
                    ${SUDO:-} ln -sf "$_ts_dir/testssl.sh" /usr/local/bin/testssl.sh && \
                    ok "testssl.sh installed from GitHub" || \
                    warn "testssl.sh install failed"
            fi
        else
            brew install testssl 2>/dev/null && ok "testssl installed" || warn "testssl install failed"
        fi
    else
        ok "testssl.sh already installed"
    fi

    # ── sslscan ───────────────────────────────────────────────────────────────
    if ! command -v sslscan &>/dev/null; then
        log "Installing sslscan"
        if [ "$PLATFORM" = "linux" ]; then
            if ${SUDO:-} apt-get install -y sslscan 2>/dev/null; then
                ok "sslscan installed via apt"
            else
                warn "apt install failed — building sslscan from source (github.com/rbsec/sslscan)"
                ${SUDO:-} apt-get install -y git gcc make libssl-dev 2>/dev/null || true
                local _ss_dir
                _ss_dir="$(mktemp -d)"
                if git clone --depth 1 https://github.com/rbsec/sslscan.git "$_ss_dir" 2>/dev/null && \
                   make -C "$_ss_dir" static 2>/dev/null; then
                    # Try system-wide install (needs root); fall back to ~/.local/bin
                    if sudo install -m 755 "$_ss_dir/sslscan" /usr/local/bin/sslscan 2>/dev/null; then
                        ok "sslscan built and installed to /usr/local/bin"
                    else
                        mkdir -p "$HOME/.local/bin"
                        install -m 755 "$_ss_dir/sslscan" "$HOME/.local/bin/sslscan"
                        export PATH="$HOME/.local/bin:$PATH"
                        ok "sslscan built and installed to ~/.local/bin (no sudo available)"
                    fi
                else
                    warn "sslscan build failed — install manually: https://github.com/rbsec/sslscan"
                fi
                rm -rf "$_ss_dir"
            fi
        else
            brew install sslscan 2>/dev/null && ok "sslscan installed" || warn "sslscan install failed"
        fi
    else
        ok "sslscan already installed"
    fi
}

# ── Self-update (re-exec if update.sh itself changed on GitHub) ────────────────────

self_update() {
    cd "$INSTALL_DIR"

    # Quick fetch to get the current remote state (idempotent after the main fetch)
    git fetch origin main --quiet 2>/dev/null || return 0

    local script_name="update.sh"
    local this_script
    this_script="$(realpath "${BASH_SOURCE[0]:-$0}")"

    # git ls-tree format: "100755 blob <blob-sha>\tupdate.sh"
    local remote_blob local_blob
    remote_blob="$(git ls-tree origin/main -- "$script_name" 2>/dev/null | awk '{print $3}')"
    local_blob="$(git hash-object "$this_script" 2>/dev/null)"

    if [ -z "$remote_blob" ] || [ -z "$local_blob" ] || [ "$remote_blob" = "$local_blob" ]; then
        return 0  # already up to date or cannot compare
    fi

    log "update.sh has changed on GitHub — applying self-update and restarting..."
    git checkout origin/main -- "$script_name" 2>/dev/null
    chmod +x "$this_script"
    ok "New update.sh applied"
    echo
    # Replace the current process with the new script, forwarding all arguments
    exec bash "$this_script" "$@"
}

# ── Merge .env.example changes into .env ──────────────────────────────────────

merge_env_file() {
    local env_path="$INSTALL_DIR/.env"
    local example_path="$INSTALL_DIR/.env.example"

    [ -f "$env_path" ]     || return 0
    [ -f "$example_path" ] || return 0

    if ! command -v python3 &>/dev/null; then
        warn ".env merge skipped — python3 not found"
        return 0
    fi

    log "Merging .env.example changes into .env..."

    python3 - "$env_path" "$example_path" "${OLD_ENV_KEYS_FILE:-}" <<'PYEOF'
import sys, os, re

env_path      = sys.argv[1]
example_path  = sys.argv[2]
old_keys_file = sys.argv[3] if len(sys.argv) > 3 else ""

KEY_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=')

# Load old official keys (snapshot taken before the update)
old_official = set()
if old_keys_file and os.path.isfile(old_keys_file):
    with open(old_keys_file) as f:
        old_official = {line.strip() for line in f if line.strip()}

# Parse .env.example into ordered sections: key -> [preceding lines + key line]
# dict preserves insertion order in Python 3.7+
sections = {}
buf = []
with open(example_path) as f:
    for raw in f:
        line = raw.rstrip('\n')
        m = KEY_RE.match(line)
        if m:
            sections[m.group(1)] = buf + [line]
            buf = []
        else:
            buf.append(line)

new_official = set(sections.keys())
# Only remove keys that were in the OLD official set and are now gone
removed_keys = (old_official - new_official) if old_official else set()
added_keys   = new_official - old_official

if not added_keys and not removed_keys:
    print("[i] .env is already in sync with .env.example")
    sys.exit(0)

# Read .env and drop keys that were removed from .env.example
with open(env_path) as f:
    env_lines = f.read().splitlines()

result = []
for line in env_lines:
    m = KEY_RE.match(line)
    if m and m.group(1) in removed_keys:
        print("[i]   Removed key: %s" % m.group(1))
        continue
    result.append(line)

# Keys already present in .env (after removal)
existing = {KEY_RE.match(l).group(1) for l in result if KEY_RE.match(l)}

# Append new keys (in .env.example order) not yet in .env
# Dedup set: skip comment/blank lines already present in .env to avoid
# re-adding e.g. the '# OPENAI_MODEL=gpt-4o' block that a user may have
# already uncommented and customised.
existing_lines = set(result)

any_added = False
for key, sec_lines in sections.items():
    if key not in added_keys:
        continue
    if key in existing:
        continue
    # Comment/blank lines preceding the key= line — skip if already in .env
    for sec_line in sec_lines[:-1]:
        if sec_line not in existing_lines:
            result.append(sec_line)
    # Always append the key=value line itself
    result.append(sec_lines[-1])
    print("[+]   Added key: %s" % key)
    any_added = True

if removed_keys or any_added:
    content = '\n'.join(result)
    if content and not content.endswith('\n'):
        content += '\n'
    with open(env_path, 'w') as f:
        f.write(content)
    print("[+] .env updated")
else:
    print("[i] .env is already in sync with .env.example")
PYEOF
}

# ── Summary banner ─────────────────────────────────────────────────────────────

print_summary() {
    local updated=$1
    local commit="${APPLIED_COMMIT:-$(git -C "$INSTALL_DIR" rev-parse --short HEAD 2>/dev/null || echo "unknown")}"

    echo
    echo "  =========================================="
    echo "       AutoRecon - Update Complete"
    echo "  =========================================="
    echo
    echo "  Install dir  : $INSTALL_DIR"
    echo "  Platform     : $PLATFORM"
    echo "  Commit       : $commit"
    if [ "$updated" = "yes" ]; then
        echo -e "  Status       : ${COLOR_GREEN}Code updated successfully${COLOR_RESET}"
    else
        echo -e "  Status       : ${COLOR_GREEN}Already up to date${COLOR_RESET}"
    fi
    echo
    echo "  Your scan results, plugin results and user plugins are intact."
    echo
    if [ "$PLATFORM" = "linux" ]; then
        echo "  Run AutoRecon:  AutoRecon"
    else
        echo "  Run AutoRecon:  python3 AutoRecon.py"
    fi
    echo
}

# ── Main ───────────────────────────────────────────────────────────────────────

echo
echo "  =========================================="
echo "       AutoRecon Updater (Linux / macOS)"
echo "  =========================================="
echo

detect_platform
assert_git
find_install_dir
info "Install dir: $INSTALL_DIR"
info "Platform   : $PLATFORM"
echo

assert_idle
connect_repository

# Check if update.sh itself was updated on GitHub and re-exec if so.
self_update "$@"

save_user_data

UPDATED="no"
if update_code; then
    UPDATED="yes"
fi

restore_user_data
merge_env_file
show_user_plugins
update_deps
update_optional_tools
chmod +x "$INSTALL_DIR/update.sh"
print_summary "$UPDATED"
[ -n "$OLD_ENV_KEYS_FILE" ] && rm -f "$OLD_ENV_KEYS_FILE"
