#!/usr/bin/env bash
set -euo pipefail

# VIEWPOINT one-command installer (no sudo, no Rust required).
# Re-run at any time to update to the latest release.

OWNER="me3i"
REPO="viewpoint"
ASSET="viewpoint-x86_64-unknown-linux-musl.tar.gz"
CHECKSUM_ASSET="${ASSET}.sha256"
RELEASE_BASE_URL="https://github.com/${OWNER}/${REPO}/releases/latest/download"

info() { printf '[viewpoint] %s\n' "$*"; }
err()  { printf '[viewpoint] error: %s\n' "$*" >&2; }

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
trap 'rm -rf "$TMP_DIR"' EXIT

ARCHIVE_PATH="${TMP_DIR}/${ASSET}"
CHECKSUM_PATH="${TMP_DIR}/${CHECKSUM_ASSET}"

# 4. Obtain release archive and checksum (strict HTTPS by default).
if [ -n "${VIEWPOINT_RELEASE_DIR:-}" ]; then
    if [ ! -f "${VIEWPOINT_RELEASE_DIR}/${ASSET}" ] || [ ! -f "${VIEWPOINT_RELEASE_DIR}/${CHECKSUM_ASSET}" ]; then
        err "Local release files not found in VIEWPOINT_RELEASE_DIR: ${VIEWPOINT_RELEASE_DIR}"
        err "Expected ${ASSET} and ${CHECKSUM_ASSET}."
        exit 1
    fi
    info "Using local release files from ${VIEWPOINT_RELEASE_DIR}"
    cp "${VIEWPOINT_RELEASE_DIR}/${ASSET}" "$ARCHIVE_PATH"
    cp "${VIEWPOINT_RELEASE_DIR}/${CHECKSUM_ASSET}" "$CHECKSUM_PATH"
else
    info "Downloading latest VIEWPOINT release from GitHub..."
    if ! curl -fsSL --proto '=https' --tlsv1.2 -o "$ARCHIVE_PATH" "${RELEASE_BASE_URL}/${ASSET}"; then
        err "Failed to download ${RELEASE_BASE_URL}/${ASSET}."
        err "Check your internet connection and verify a release exists at https://github.com/${OWNER}/${REPO}/releases/latest."
        exit 1
    fi
    if ! curl -fsSL --proto '=https' --tlsv1.2 -o "$CHECKSUM_PATH" "${RELEASE_BASE_URL}/${CHECKSUM_ASSET}"; then
        err "Failed to download ${RELEASE_BASE_URL}/${CHECKSUM_ASSET}."
        err "Refusing to install without a verified SHA-256 checksum."
        exit 1
    fi
fi

# 5. Verify SHA-256 checksum before extracting anything.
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
info "Checksum verified (SHA-256)."

# 6. Extract archive safely and validate expected contents.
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
info "Installed ${VER} to ${BIN_PATH}"
info "Desktop entry: ${DESKTOP_DEST}"
if [ -f "$ICON_DEST" ]; then
    info "Icon:          ${ICON_DEST}"
fi
info "Shell PATH configured for bash, zsh, and fish."
info "Open a new terminal (or run: export PATH=\"${BIN_DIR}:\$PATH\") and run: viewpoint"
