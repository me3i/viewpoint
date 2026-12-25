#!/usr/bin/env bash
set -euo pipefail

# VIEWPOINT installer (no sudo, safe to re-run to update).

MIN_RUST_MAJOR=1
MIN_RUST_MINOR=85
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info()  { printf '[viewpoint] %s\n' "$*"; }
warn()  { printf '[viewpoint] warning: %s\n' "$*" >&2; }
err()   { printf '[viewpoint] error: %s\n' "$*" >&2; }

if [ ! -f "$SCRIPT_DIR/Cargo.toml" ] || [ ! -d "$SCRIPT_DIR/crates/viewpoint-cli" ]; then
    err "Run ./install.sh from the root of the viewpoint repository."
    exit 1
fi

# 1. Check for Rust (rustc + cargo) and minimum version.
if ! command -v rustc >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
    err "Rust (rustc and cargo) is required but was not found on PATH."
    err "Install it without root via rustup:"
    err "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    err "Then restart your shell (or run: source \"\$HOME/.cargo/env\") and re-run ./install.sh."
    exit 1
fi

RUSTC_VER_STR="$(rustc --version)"
RUSTC_VER="$(printf '%s' "$RUSTC_VER_STR" | awk '{print $2}')"
RUSTC_MAJOR="$(printf '%s' "$RUSTC_VER" | cut -d. -f1)"
RUSTC_MINOR="$(printf '%s' "$RUSTC_VER" | cut -d. -f2)"

if ! printf '%s' "$RUSTC_MAJOR" | grep -qE '^[0-9]+$' || ! printf '%s' "$RUSTC_MINOR" | grep -qE '^[0-9]+$'; then
    err "Could not parse rustc version: $RUSTC_VER_STR"
    exit 1
fi

if [ "$RUSTC_MAJOR" -lt "$MIN_RUST_MAJOR" ] || { [ "$RUSTC_MAJOR" -eq "$MIN_RUST_MAJOR" ] && [ "$RUSTC_MINOR" -lt "$MIN_RUST_MINOR" ]; }; then
    err "Rust >= ${MIN_RUST_MAJOR}.${MIN_RUST_MINOR} is required, but found ${RUSTC_VER}."
    err "Update Rust with:"
    err "  rustup update stable"
    exit 1
fi

# 2. Check for a C compiler (needed to link native crates such as libsqlite3/bundled deps).
CC_BIN=""
for cand in "${CC:-}" cc gcc clang; do
    if [ -n "$cand" ] && command -v "$cand" >/dev/null 2>&1; then
        CC_BIN="$cand"
        break
    fi
done

if [ -z "$CC_BIN" ]; then
    err "A C compiler (cc, gcc, or clang) is required to build VIEWPOINT, but none was found."
    err "Install your distro's build tools, for example:"
    err "  Debian/Ubuntu: apt install build-essential pkg-config"
    err "  Fedora:        dnf install gcc make"
    err "  Arch:          pacman -S base-devel"
    err "  Alpine:        apk add build-base"
    exit 1
fi

info "Found $RUSTC_VER_STR and C compiler: $CC_BIN"

# 3. Build and install with --locked (never uses sudo; safe to re-run to update).
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
BIN_DIR="$CARGO_HOME_DIR/bin"
BIN_PATH="$BIN_DIR/viewpoint"

info "Building and installing VIEWPOINT (cargo install --locked --force)..."
cargo install --path "$SCRIPT_DIR/crates/viewpoint-cli" --locked --force

if [ ! -x "$BIN_PATH" ]; then
    err "Expected installed binary at $BIN_PATH, but it was not found."
    exit 1
fi

# 4. Prepare XDG directories and manifest so uninstall.sh removes only what we added.
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
MANIFEST_DIR="$DATA_HOME/viewpoint"
MANIFEST="$MANIFEST_DIR/install-manifest"
mkdir -p "$MANIFEST_DIR"

MARKER_START="# >>> viewpoint installer >>>"
MARKER_END="# <<< viewpoint installer <<<"

# Ensure PATH contains $BIN_DIR cleanly in bash, zsh, and fish (idempotent).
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
        record_manifest "created_rc:$rc_file"
    fi
    record_manifest "rc:$rc_file"
}

record_manifest() {
    local entry="$1"
    if [ ! -f "$MANIFEST" ] || ! grep -qxF "$entry" "$MANIFEST"; then
        printf '%s\n' "$entry" >> "$MANIFEST"
    fi
}

record_manifest "bin:$BIN_PATH"

# Configure bash
add_posix_path_block "$HOME/.bashrc"
if [ -f "$HOME/.bash_profile" ]; then
    add_posix_path_block "$HOME/.bash_profile"
fi

# Configure zsh
add_posix_path_block "$HOME/.zshrc"

# Configure fish via dedicated drop-in file (clean to remove on uninstall)
FISH_CONF_DIR="$CONFIG_HOME/fish/conf.d"
FISH_CONF_FILE="$FISH_CONF_DIR/viewpoint.fish"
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
record_manifest "file:$FISH_CONF_FILE"

# 5. Install desktop entry and scalable SVG icon for Linux app launchers.
APPS_DIR="$DATA_HOME/applications"
ICONS_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_DEST="$APPS_DIR/viewpoint.desktop"
ICON_DEST="$ICONS_DIR/viewpoint.svg"

mkdir -p "$APPS_DIR" "$ICONS_DIR"
cp "$SCRIPT_DIR/assets/viewpoint.svg" "$ICON_DEST"
record_manifest "file:$ICON_DEST"

# Use absolute binary path in Exec so GUI launchers find it even without shell rc files.
sed "s|^Exec=viewpoint$|Exec=$BIN_PATH|" "$SCRIPT_DIR/assets/viewpoint.desktop" > "$DESKTOP_DEST"
chmod 644 "$DESKTOP_DEST"
record_manifest "file:$DESKTOP_DEST"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t "$DATA_HOME/icons/hicolor" >/dev/null 2>&1 || true
fi

VER="$("$BIN_PATH" --version 2>/dev/null || echo 'viewpoint')"
info "Installed $VER to $BIN_PATH"
info "Desktop entry: $DESKTOP_DEST"
info "Icon:          $ICON_DEST"
info "Shell PATH configured for bash, zsh, and fish."
info "Open a new terminal (or run: export PATH=\"$BIN_DIR:\$PATH\") and run: viewpoint"
