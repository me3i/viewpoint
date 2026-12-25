#!/usr/bin/env bash
set -euo pipefail

# VIEWPOINT uninstaller (no sudo; removes only what get.sh or install.sh added).

info() { printf '[viewpoint] %s\n' "$*"; }

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
MANIFEST_DIR="$DATA_HOME/viewpoint"
MANIFEST="$MANIFEST_DIR/install-manifest"

MARKER_START="# >>> viewpoint installer >>>"
MARKER_END="# <<< viewpoint installer <<<"

strip_marker_block() {
    local file="$1"
    [ -f "$file" ] || return 0
    grep -qF "$MARKER_START" "$file" || return 0
    local tmp
    tmp="$(mktemp)"
    awk -v start="$MARKER_START" -v end="$MARKER_END" '
        $0 == start { skip=1; next }
        $0 == end   { skip=0; next }
        !skip       { print }
    ' "$file" > "$tmp"
    mv "$tmp" "$file"
    info "Removed VIEWPOINT PATH block from $file"
}

removed_any="0"
created_rc_files=()

if [ -f "$MANIFEST" ]; then
    while IFS= read -r line; do
        case "$line" in
            bin:*)
                bin_path="${line#bin:}"
                if [ -e "$bin_path" ]; then
                    if [ "$bin_path" = "$CARGO_HOME_DIR/bin/viewpoint" ] && command -v cargo >/dev/null 2>&1; then
                        cargo uninstall viewpoint-cli >/dev/null 2>&1 || rm -f "$bin_path"
                    else
                        rm -f "$bin_path"
                    fi
                    info "Removed binary $bin_path"
                    removed_any="1"
                fi
                ;;
            file:*)
                fpath="${line#file:}"
                if [ -e "$fpath" ]; then
                    rm -f "$fpath"
                    info "Removed $fpath"
                    removed_any="1"
                fi
                ;;
            created_rc:*)
                created_rc_files+=("${line#created_rc:}")
                ;;
            rc:*)
                rc_path="${line#rc:}"
                if [ -f "$rc_path" ] && grep -qF "$MARKER_START" "$rc_path"; then
                    strip_marker_block "$rc_path"
                    removed_any="1"
                fi
                ;;
        esac
    done < "$MANIFEST"

    # If install.sh created an rc file and removing our block left it completely blank, delete it.
    if [ "${#created_rc_files[@]}" -gt 0 ]; then
        for rc in "${created_rc_files[@]}"; do
            if [ -f "$rc" ] && ! grep -q '[^[:space:]]' "$rc"; then
                rm -f "$rc"
                info "Removed empty rc file we created: $rc"
            fi
        done
    fi

    rm -f "$MANIFEST"
    # Only remove manifest dir if empty (never delete user history.db).
    rmdir "$MANIFEST_DIR" >/dev/null 2>&1 || true
else
    # Fallback when no manifest exists: only remove standard get.sh / install.sh paths if present.
    if [ -e "$HOME/.local/bin/viewpoint" ]; then
        rm -f "$HOME/.local/bin/viewpoint"
        info "Removed binary $HOME/.local/bin/viewpoint"
        removed_any="1"
    fi
    if [ -e "$CARGO_HOME_DIR/bin/viewpoint" ]; then
        if command -v cargo >/dev/null 2>&1; then
            cargo uninstall viewpoint-cli >/dev/null 2>&1 || rm -f "$CARGO_HOME_DIR/bin/viewpoint"
        else
            rm -f "$CARGO_HOME_DIR/bin/viewpoint"
        fi
        info "Removed binary $CARGO_HOME_DIR/bin/viewpoint"
        removed_any="1"
    fi
    for fpath in \
        "$CONFIG_HOME/fish/conf.d/viewpoint.fish" \
        "$DATA_HOME/applications/viewpoint.desktop" \
        "$DATA_HOME/icons/hicolor/scalable/apps/viewpoint.svg"; do
        if [ -e "$fpath" ]; then
            rm -f "$fpath"
            info "Removed $fpath"
            removed_any="1"
        fi
    done
    for rc_path in "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc"; do
        if [ -f "$rc_path" ] && grep -qF "$MARKER_START" "$rc_path"; then
            strip_marker_block "$rc_path"
            removed_any="1"
        fi
    done
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t "$DATA_HOME/icons/hicolor" >/dev/null 2>&1 || true
fi

if [ "$removed_any" = "1" ]; then
    info "Uninstall complete. User data (such as history.db and YARA rules) was left untouched."
else
    info "Nothing from get.sh or install.sh was found to remove."
fi
