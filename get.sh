#!/usr/bin/env bash
set -euo pipefail

# VIEWPOINT one-command installer (no sudo, no Rust required).
# Re-run at any time to update to the latest release.

OWNER="me3i"
REPO="viewpoint"
ASSET="viewpoint-x86_64-unknown-linux-musl.tar.gz"
CHECKSUM_ASSET="${ASSET}.sha256"
RELEASE_BASE_URL="https://github.com/${OWNER}/${REPO}/releases/latest/download"

# --- Styling & terminal detection ---
IS_TTY=0
if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
    IS_TTY=1
fi

USE_COLOR=0
if [ "$IS_TTY" = "1" ] && [ -z "${NO_COLOR:-}" ]; then
    USE_COLOR=1
fi

if [ "$USE_COLOR" = "1" ]; then
    if [ "${COLORTERM:-}" = "truecolor" ] || [ "${COLORTERM:-}" = "24bit" ]; then
        C_RED=$'\033[38;2;192;48;58m'
        C_RED_BOLD=$'\033[1;38;2;192;48;58m'
        C_PINK=$'\033[38;2;244;167;185m'
        C_CYAN=$'\033[38;2;110;231;242m'
        C_DIM=$'\033[38;2;120;124;142m'
        C_TRACK=$'\033[38;2;52;56;70m'
        C_OK=$'\033[1;38;2;74;222;128m'
        G0=$'\033[1;38;2;244;167;185m'
        G1=$'\033[1;38;2;246;185;199m'
        G2=$'\033[1;38;2;248;202;213m'
        G3=$'\033[1;38;2;250;220;227m'
        G4=$'\033[1;38;2;253;237;241m'
        G5=$'\033[1;38;2;255;255;255m'
    else
        C_RED=$'\033[31m'
        C_RED_BOLD=$'\033[1;31m'
        C_PINK=$'\033[38;5;217m'
        C_CYAN=$'\033[36m'
        C_DIM=$'\033[2m'
        C_TRACK=$'\033[90m'
        C_OK=$'\033[1;32m'
        G0=$'\033[1;38;5;217m'
        G1=$'\033[1;38;5;218m'
        G2=$'\033[1;38;5;224m'
        G3=$'\033[1;38;5;225m'
        G4=$'\033[1;38;5;230m'
        G5=$'\033[1;38;5;231m'
    fi
    C_BOLD=$'\033[1m'
    C_RESET=$'\033[0m'
else
    C_RED=''
    C_RED_BOLD=''
    C_PINK=''
    C_CYAN=''
    C_DIM=''
    C_TRACK=''
    C_OK=''
    G0='' G1='' G2='' G3='' G4='' G5=''
    C_BOLD=''
    C_RESET=''
fi

TMP_DIR=""
CURSOR_HIDDEN=0

cleanup() {
    if [ "$CURSOR_HIDDEN" = "1" ]; then
        printf '\033[?25h'
        CURSOR_HIDDEN=0
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

clear_bar_line() {
    if [ "$IS_TTY" = "1" ]; then
        printf '\r\033[2K'
    fi
}

err() {
    clear_bar_line
    printf '%s[viewpoint] error:%s %s\n' "$C_RED_BOLD" "$C_RESET" "$*" >&2
}

print_banner() {
    if [ "$IS_TTY" = "1" ]; then
        printf '\033[?25l'
        CURSOR_HIDDEN=1
    fi
    printf '\n'
    printf '  %s┌─────────────────────────────────────────────────────────────────────────┐%s\n' "$C_RED" "$C_RESET"
    printf '  %s│%s %s██╗   ██╗██╗███████╗██╗    ██╗██████╗  ██████╗ ██╗███╗   ██╗████████╗%s %s│%s\n' "$C_RED" "$C_RESET" "$G0" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s│%s %s██║   ██║██║██╔════╝██║    ██║██╔══██╗██╔═══██╗██║████╗  ██║╚══██╔══╝%s %s│%s\n' "$C_RED" "$C_RESET" "$G1" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s│%s %s██║   ██║██║█████╗  ██║ █╗ ██║██████╔╝██║   ██║██║██╔██╗ ██║   ██║   %s %s│%s\n' "$C_RED" "$C_RESET" "$G2" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s│%s %s╚██╗ ██╔╝██║██╔══╝  ██║███╗██║██╔═══╝ ██║   ██║██║██║╚██╗██║   ██║   %s %s│%s\n' "$C_RED" "$C_RESET" "$G3" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s│%s %s ╚████╔╝ ██║███████╗╚███╔███╔╝██║     ╚██████╔╝██║██║ ╚████║   ██║   %s %s│%s\n' "$C_RED" "$C_RESET" "$G4" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s│%s %s  ╚═══╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝      ╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   %s %s│%s\n' "$C_RED" "$C_RESET" "$G5" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s├─────────────────────────────────────────────────────────────────────────┤%s\n' "$C_RED" "$C_RESET"
    printf '  %s│%s  %s// THE OMNISCIENT EYE%s  %s·%s  %sOFFLINE%s  %s·%s  %sPURE RUST%s  %s·%s  %sby %sme3i%s               %s│%s\n' \
        "$C_RED" "$C_RESET" "$C_PINK" "$C_RESET" "$C_DIM" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" "$C_DIM" "$C_PINK" "$C_RESET" "$C_RED" "$C_RESET"
    printf '  %s└─────────────────────────────────────────────────────────────────────────┘%s\n' "$C_RED" "$C_RESET"
    if [ "$IS_TTY" = "1" ]; then
        printf '\n'
        printf '  %s◈%s %sTARGET%s   linux-x86_64-musl (static)\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        sleep 0.04
        printf '  %s◈%s %sACCESS%s   user-space (zero sudo required)\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        sleep 0.04
        printf '  %s◈%s %sVERIFY%s   SHA-256 cryptographic checksum gate\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        sleep 0.04
    fi
    printf '\n'
}

SPINNER_IDX=0
render_bar() {
    local pct="$1"
    local label="$2"
    local width=28
    local filled=$(( pct * width / 100 ))
    local empty=$(( width - filled ))
    local bar_fill=""
    local bar_empty=""
    local i
    local frames=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")
    local spin="${frames[$(( SPINNER_IDX % 10 ))]}"
    SPINNER_IDX=$(( SPINNER_IDX + 1 ))

    if [ "$IS_TTY" != "1" ]; then
        printf '[viewpoint] %3d%%  %s\n' "$pct" "$label"
        return 0
    fi

    for ((i = 0; i < filled; i++)); do
        bar_fill="${bar_fill}▰"
    done
    for ((i = 0; i < empty; i++)); do
        bar_empty="${bar_empty}▱"
    done

    if [ "$pct" -ge 100 ]; then
        spin="✔"
    fi

    printf '\r\033[2K  %s%s%s %s[%s%s%s%s%s]%s %s%3d%%%s  %s%s%s' \
        "$C_CYAN" "$spin" "$C_RESET" \
        "$C_DIM" \
        "$C_RED_BOLD" "$bar_fill" \
        "$C_TRACK" "$bar_empty" \
        "$C_DIM" "$C_RESET" \
        "$C_BOLD" "$pct" "$C_RESET" \
        "$C_PINK" "$label" "$C_RESET"
}

step_to() {
    local current="$1"
    local target="$2"
    local label="$3"
    if [ "$IS_TTY" = "1" ]; then
        local p="$current"
        while [ "$p" -le "$target" ]; do
            render_bar "$p" "$label"
            if [ "$p" -lt "$target" ]; then
                sleep 0.015
            fi
            p=$(( p + 2 ))
        done
        if [ $(( (p - 2) )) -ne "$target" ]; then
            render_bar "$target" "$label"
        fi
    else
        render_bar "$target" "$label"
    fi
}

download_with_progress() {
    local url="$1"
    local dest="$2"
    local start_pct="$3"
    local end_pct="$4"
    local label="$5"

    if [ "$IS_TTY" != "1" ]; then
        render_bar "$start_pct" "$label"
        curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url"
        return $?
    fi

    local curl_err="${TMP_DIR}/curl.err"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url" 2>"$curl_err" &
    local pid=$!
    local pct="$start_pct"

    while kill -0 "$pid" 2>/dev/null; do
        render_bar "$pct" "$label"
        if [ "$pct" -lt "$end_pct" ]; then
            pct=$(( pct + 1 ))
        fi
        sleep 0.12
    done

    local rc=0
    wait "$pid" || rc=$?
    if [ "$rc" -ne 0 ]; then
        if [ -s "$curl_err" ]; then
            clear_bar_line
            cat "$curl_err" >&2
        fi
        return "$rc"
    fi
    return 0
}

# --- Main ---
print_banner
step_to 0 10 "Checking system..."

# 1. Check platform compatibility.
OS="$(uname -s 2>/dev/null || printf 'unknown')"
ARCH="$(uname -m 2>/dev/null || printf 'unknown')"

if [ "$OS" != "Linux" ]; then
    err "Unsupported operating system: ${OS}."
    err "This installer currently supports Linux x86_64 only."
    exit 1
fi

case "$ARCH" in
    x86_64|amd64) ;;
    *)
        err "Unsupported CPU architecture: ${ARCH}."
        err "This installer currently supports Linux x86_64 only."
        exit 1
        ;;
esac

if [ -z "${HOME:-}" ]; then
    err "HOME is not set. Please set HOME and re-run."
    exit 1
fi

# 2. Check required tools.
require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        err "Required command '$1' was not found on PATH."
        err "Install it with your distro package manager and re-run."
        exit 1
    fi
}

require_cmd tar
require_cmd mktemp

SHA256_TOOL=""
if command -v sha256sum >/dev/null 2>&1; then
    SHA256_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    SHA256_TOOL="shasum"
else
    err "Neither 'sha256sum' nor 'shasum' was found on PATH."
    err "A SHA-256 tool is required to verify the download integrity."
    exit 1
fi

if [ -z "${VIEWPOINT_RELEASE_DIR:-}" ]; then
    require_cmd curl
fi

# 3. Prepare a temporary workspace cleaned up on exit.
TMP_DIR="$(mktemp -d)"

ARCHIVE_PATH="${TMP_DIR}/${ASSET}"
CHECKSUM_PATH="${TMP_DIR}/${CHECKSUM_ASSET}"

# 4. Obtain release archive and checksum (strict HTTPS by default).
if [ -n "${VIEWPOINT_RELEASE_DIR:-}" ]; then
    if [ ! -f "${VIEWPOINT_RELEASE_DIR}/${ASSET}" ] || [ ! -f "${VIEWPOINT_RELEASE_DIR}/${CHECKSUM_ASSET}" ]; then
        err "Local release files not found in VIEWPOINT_RELEASE_DIR: ${VIEWPOINT_RELEASE_DIR}"
        err "Expected ${ASSET} and ${CHECKSUM_ASSET}."
        exit 1
    fi
    step_to 12 54 "Loading local release files..."
    cp "${VIEWPOINT_RELEASE_DIR}/${ASSET}" "$ARCHIVE_PATH"
    cp "${VIEWPOINT_RELEASE_DIR}/${CHECKSUM_ASSET}" "$CHECKSUM_PATH"
else
    if ! download_with_progress "${RELEASE_BASE_URL}/${ASSET}" "$ARCHIVE_PATH" 12 54 "Downloading latest release..."; then
        err "Failed to download ${RELEASE_BASE_URL}/${ASSET}."
        err "Check your internet connection and verify a release exists at https://github.com/${OWNER}/${REPO}/releases/latest."
        exit 1
    fi
    if ! download_with_progress "${RELEASE_BASE_URL}/${CHECKSUM_ASSET}" "$CHECKSUM_PATH" 56 64 "Downloading SHA-256 checksum..."; then
        err "Failed to download ${RELEASE_BASE_URL}/${CHECKSUM_ASSET}."
        err "Refusing to install without a verified SHA-256 checksum."
        exit 1
    fi
fi

# 5. Verify SHA-256 checksum before extracting anything.
step_to 66 72 "Verifying SHA-256 checksum..."
EXPECTED_HASH="$(awk '{print $1; exit}' "$CHECKSUM_PATH" | tr '[:upper:]' '[:lower:]')"
if ! printf '%s' "$EXPECTED_HASH" | grep -qE '^[0-9a-f]{64}$'; then
    err "Invalid SHA-256 checksum format in ${CHECKSUM_ASSET}."
    exit 1
fi

if [ "$SHA256_TOOL" = "sha256sum" ]; then
    ACTUAL_HASH="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
else
    ACTUAL_HASH="$(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')"
fi
ACTUAL_HASH="$(printf '%s' "$ACTUAL_HASH" | tr '[:upper:]' '[:lower:]')"

if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
    err "SHA-256 checksum verification failed!"
    err "  Expected: ${EXPECTED_HASH}"
    err "  Actual:   ${ACTUAL_HASH}"
    err "Aborting installation."
    exit 1
fi

# 6. Extract archive safely and validate expected contents.
step_to 74 80 "Extracting archive..."
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
if ! tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"; then
    err "Failed to extract ${ASSET}."
    exit 1
fi

if [ ! -f "${EXTRACT_DIR}/viewpoint" ]; then
    err "Release archive did not contain the 'viewpoint' binary."
    exit 1
fi

# 7. Install binary to ~/.local/bin (atomic replace for safe updates).
step_to 82 88 "Installing to ~/.local/bin..."
BIN_DIR="${HOME}/.local/bin"
BIN_PATH="${BIN_DIR}/viewpoint"
mkdir -p "$BIN_DIR"

TMP_BIN="${BIN_DIR}/.viewpoint.tmp.$$"
cp "${EXTRACT_DIR}/viewpoint" "$TMP_BIN"
chmod 755 "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN_PATH"

if [ ! -x "$BIN_PATH" ]; then
    err "Failed to install executable binary at ${BIN_PATH}."
    exit 1
fi

# 8. Prepare XDG directories and manifest so uninstall.sh removes only what we added.
step_to 90 94 "Configuring PATH (bash, zsh, fish)..."
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
MANIFEST_DIR="${DATA_HOME}/viewpoint"
MANIFEST="${MANIFEST_DIR}/install-manifest"
mkdir -p "$MANIFEST_DIR"

MARKER_START="# >>> viewpoint installer >>>"
MARKER_END="# <<< viewpoint installer <<<"

record_manifest() {
    local entry="$1"
    if [ ! -f "$MANIFEST" ] || ! grep -qxF "$entry" "$MANIFEST"; then
        printf '%s\n' "$entry" >> "$MANIFEST"
    fi
}

add_posix_path_block() {
    local rc_file="$1"
    local created="0"
    if [ ! -e "$rc_file" ]; then
        mkdir -p "$(dirname "$rc_file")"
        : > "$rc_file"
        created="1"
    fi
    if ! grep -qF "$MARKER_START" "$rc_file"; then
        {
            printf '\n%s\n' "$MARKER_START"
            printf 'case ":$PATH:" in\n'
            printf '    *:"%s":*) ;;\n' "$BIN_DIR"
            printf '    *) export PATH="%s:$PATH" ;;\n' "$BIN_DIR"
            printf 'esac\n'
            printf '%s\n' "$MARKER_END"
        } >> "$rc_file"
    fi
    if [ "$created" = "1" ]; then
        record_manifest "created_rc:${rc_file}"
    fi
    record_manifest "rc:${rc_file}"
}

record_manifest "bin:${BIN_PATH}"

# Configure bash
add_posix_path_block "${HOME}/.bashrc"
if [ -f "${HOME}/.bash_profile" ]; then
    add_posix_path_block "${HOME}/.bash_profile"
fi

# Configure zsh
add_posix_path_block "${HOME}/.zshrc"

# Configure fish via dedicated drop-in file
FISH_CONF_DIR="${CONFIG_HOME}/fish/conf.d"
FISH_CONF_FILE="${FISH_CONF_DIR}/viewpoint.fish"
mkdir -p "$FISH_CONF_DIR"
cat > "$FISH_CONF_FILE" <<EOF
$MARKER_START
if test -d "$BIN_DIR"
    if command -q fish_add_path
        fish_add_path -g "$BIN_DIR"
    else if not contains "$BIN_DIR" \$PATH
        set -gx PATH "$BIN_DIR" \$PATH
    end
end
$MARKER_END
EOF
record_manifest "file:${FISH_CONF_FILE}"

# 9. Install desktop entry and SVG icon for Linux app launchers.
step_to 95 98 "Adding app launcher..."
APPS_DIR="${DATA_HOME}/applications"
ICONS_DIR="${DATA_HOME}/icons/hicolor/scalable/apps"
DESKTOP_DEST="${APPS_DIR}/viewpoint.desktop"
ICON_DEST="${ICONS_DIR}/viewpoint.svg"

mkdir -p "$APPS_DIR" "$ICONS_DIR"

if [ -f "${EXTRACT_DIR}/assets/viewpoint.svg" ]; then
    cp "${EXTRACT_DIR}/assets/viewpoint.svg" "$ICON_DEST"
    chmod 644 "$ICON_DEST"
    record_manifest "file:${ICON_DEST}"
fi

if [ -f "${EXTRACT_DIR}/assets/viewpoint.desktop" ]; then
    sed "s|^Exec=viewpoint$|Exec=${BIN_PATH}|" "${EXTRACT_DIR}/assets/viewpoint.desktop" > "$DESKTOP_DEST"
    chmod 644 "$DESKTOP_DEST"
    record_manifest "file:${DESKTOP_DEST}"
else
    cat > "$DESKTOP_DEST" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=VIEWPOINT
GenericName=Forensic Artifact Inspector
Comment=THE OMNISCIENT EYE. Local, offline, pure-Rust forensic investigation engine.
Exec=${BIN_PATH}
Icon=viewpoint
Terminal=true
Categories=Security;Utility;System;
Keywords=forensics;security;malware;hex;strings;archive;ctf;
StartupNotify=false
EOF
    chmod 644 "$DESKTOP_DEST"
    record_manifest "file:${DESKTOP_DEST}"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true
fi

VER="$("$BIN_PATH" --version 2>/dev/null || printf 'viewpoint')"
step_to 99 100 "SYSTEM ONLINE"
printf '\n\n'
printf '  %s┌────────────────────────────────────────────────────────────────────┐%s\n' "$C_OK" "$C_RESET"
printf '  %s│%s  %s✔ %s INSTALLED%s  %s// READY FOR INVESTIGATION%s\n' "$C_OK" "$C_RESET" "$C_OK" "$VER" "$C_RESET" "$C_DIM" "$C_RESET"
printf '  %s├────────────────────────────────────────────────────────────────────┤%s\n' "$C_DIM" "$C_RESET"
printf '  %s│%s  %sBINARY%s    %s\n' "$C_DIM" "$C_RESET" "$C_CYAN" "$C_RESET" "$BIN_PATH"
printf '  %s│%s  %sLAUNCHER%s  %s\n' "$C_DIM" "$C_RESET" "$C_CYAN" "$C_RESET" "$DESKTOP_DEST"
printf '  %s│%s  %sSHELLS%s    bash · zsh · fish\n' "$C_DIM" "$C_RESET" "$C_CYAN" "$C_RESET"
printf '  %s│%s  %sVERIFY%s    SHA-256 matched · zero sudo\n' "$C_DIM" "$C_RESET" "$C_CYAN" "$C_RESET"
printf '  %s└────────────────────────────────────────────────────────────────────┘%s\n' "$C_OK" "$C_RESET"
printf '\n'
printf '  %sOpen a new terminal (or run: %sexport PATH="%s:$PATH"%s%s) and type %sviewpoint%s\n\n' \
    "$C_DIM" "$C_PINK" "$BIN_DIR" "$C_RESET" "$C_DIM" "$C_RED_BOLD" "$C_RESET"
