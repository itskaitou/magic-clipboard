#!/usr/bin/env bash
# Non-destructive installer for The Magic Clipboard (Linux & macOS).
# Installs the package into ~/.local/share/magic-clipboard, symlinks ~/.local/bin/magic-clipboard,
# and optionally enables the systemd --user service (Linux) or launchd LaunchAgent (macOS).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/magic-clipboard"
BIN_DIR="$HOME/.local/bin"
ENABLE_SERVICE=1

for arg in "$@"; do
  case "$arg" in
    --no-service) ENABLE_SERVICE=0 ;;
    -h|--help)
      echo "Usage: ./scripts/install.sh [--no-service]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 (3.9+) is required." >&2
  exit 1
fi

python3 -c 'import sys; assert sys.version_info >= (3, 9), "Python 3.9+ required"'

mkdir -p "$INSTALL_ROOT" "$BIN_DIR"
rm -rf "$INSTALL_ROOT/magic_clipboard" "$INSTALL_ROOT/bin"
cp -R "$REPO_DIR/magic_clipboard" "$INSTALL_ROOT/magic_clipboard"
cp -R "$REPO_DIR/bin" "$INSTALL_ROOT/bin"
chmod +x "$INSTALL_ROOT/bin/magic-clipboard"
ln -sf "$INSTALL_ROOT/bin/magic-clipboard" "$BIN_DIR/magic-clipboard"

echo "Installed magic-clipboard to $BIN_DIR/magic-clipboard"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "Note: add $BIN_DIR to your PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")."
    ;;
esac

if [ "$ENABLE_SERVICE" -eq 0 ]; then
  echo "Skipped background service setup (--no-service)."
  echo "Start manually with: magic-clipboard serve"
  exit 0
fi

OS="$(uname -s)"
if [ "$OS" = "Linux" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    mkdir -p "$UNIT_DIR"
    cp "$REPO_DIR/service/magic-clipboard.service" "$UNIT_DIR/magic-clipboard.service"
    systemctl --user daemon-reload
    systemctl --user enable --now magic-clipboard.service
    echo "Enabled systemd user service: magic-clipboard.service"
    echo "Logs: journalctl --user -u magic-clipboard -f"
  else
    echo "systemd not found; start manually with: magic-clipboard serve"
  fi
elif [ "$OS" = "Darwin" ]; then
  AGENT_DIR="$HOME/Library/LaunchAgents"
  PLIST="$AGENT_DIR/dev.itskaitou.magic-clipboard.plist"
  mkdir -p "$AGENT_DIR" "$HOME/Library/Logs"
  sed "s|__HOME__|$HOME|g" "$REPO_DIR/service/dev.itskaitou.magic-clipboard.plist" > "$PLIST"
  launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  echo "Enabled macOS LaunchAgent: $PLIST"
  echo "Logs: tail -f ~/Library/Logs/magic-clipboard.log"
else
  echo "Unsupported OS for auto-service ($OS); start manually with: magic-clipboard serve"
fi
