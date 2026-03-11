#!/bin/bash
# krowbar installer
# Symlinks 'krowbar' into ~/.local/bin (or /usr/local/bin with sudo)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KROWBAR="$SCRIPT_DIR/krowbar"

chmod +x "$KROWBAR"

# Determine install location
if [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
fi

ln -sf "$KROWBAR" "$INSTALL_DIR/krowbar"
echo "✓ Installed: $INSTALL_DIR/krowbar → $KROWBAR"

# Install default qemu.cfg into the invoking user's config dir, not root's.
REAL_HOME=$(getent passwd "${SUDO_USER:-$USER}" | cut -d: -f6)
CONFIG_DIR="$REAL_HOME/.config/krowbar"
mkdir -p "$CONFIG_DIR"
cp "$SCRIPT_DIR/qemu.cfg" "$CONFIG_DIR/qemu.cfg"
echo "✓ Installed: $CONFIG_DIR/qemu.cfg"

# Install tracers (copy individual files; preserves any user-added tracers)
mkdir -p "$CONFIG_DIR/tracers"
cp "$SCRIPT_DIR/tracers/"* "$CONFIG_DIR/tracers/"
echo "✓ Installed: $CONFIG_DIR/tracers/"

# Install bpftrace templates (same approach)
mkdir -p "$CONFIG_DIR/bpftrace"
cp "$SCRIPT_DIR/bpftrace/"*.bt "$CONFIG_DIR/bpftrace/"
echo "✓ Installed: $CONFIG_DIR/bpftrace/"

# Install perf workflow scripts
mkdir -p "$CONFIG_DIR/perf"
cp "$SCRIPT_DIR/perf/"* "$CONFIG_DIR/perf/"
chmod +x "$CONFIG_DIR/perf/"*
echo "✓ Installed: $CONFIG_DIR/perf/"

# Ensure ~/.local/bin is in PATH
if [ "$INSTALL_DIR" = "$HOME/.local/bin" ]; then
    if ! echo "$PATH" | grep -q "$HOME/.local/bin"; then
        echo ""
        echo "  Add to your shell profile:"
        echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
    fi
fi

echo ""
echo "  Run 'krowbar doctor' to verify dependencies."
echo "  Run 'krowbar --interactive' for the TUI."
