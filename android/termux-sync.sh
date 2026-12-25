#!/data/data/com.termux/files/usr/bin/bash
# Two-way Android clipboard sync via Termux + Termux:API.
#
# Requirements (install both from F-Droid):
#   1. Termux
#   2. Termux:API
#   3. Inside Termux: pkg install termux-api curl coreutils
#
# Usage:
#   MAGIC_CLIPBOARD_PEER="http://100.64.0.10:8488" ./termux-sync.sh
#   # Optional (if using --auth token or --auth both on the peer):
#   MAGIC_CLIPBOARD_TOKEN="your-secret-token" MAGIC_CLIPBOARD_PEER="http://100.64.0.10:8488" ./termux-sync.sh
set -euo pipefail

PEER="${MAGIC_CLIPBOARD_PEER:-}"
TOKEN="${MAGIC_CLIPBOARD_TOKEN:-}"
POLL="${MAGIC_CLIPBOARD_POLL:-1.5}"
DEVICE_NAME="${MAGIC_CLIPBOARD_NAME:-android}"
PAUSE_FILE="${HOME}/.config/magic-clipboard/paused"

if [ -z "$PEER" ]; then
  echo "Usage: MAGIC_CLIPBOARD_PEER=http://100.64.0.10:8488 $0" >&2
  exit 1
fi

for cmd in termux-clipboard-get termux-clipboard-set curl sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing dependency: $cmd (run: pkg install termux-api curl coreutils)" >&2
    exit 1
  fi
done

PEER="${PEER%/}"
AUTH_ARGS=()
if [ -n "$TOKEN" ]; then
  AUTH_ARGS=(-H "Authorization: Bearer $TOKEN")
fi

hash_text() {
  printf '%s' "$1" | sha256sum | awk '{print $1}'
}

LAST_LOCAL_HASH=""
LAST_REMOTE_SHA=""
LAST_LOCAL="$(termux-clipboard-get 2>/dev/null || true)"
if [ -n "$LAST_LOCAL" ]; then
  LAST_LOCAL_HASH="$(hash_text "$LAST_LOCAL")"
fi

echo "magic-clipboard (Termux): syncing with $PEER every ${POLL}s (Ctrl+C to stop)"

while true; do
  if [ -e "$PAUSE_FILE" ]; then
    sleep "$POLL"
    continue
  fi

  # 1. Check local Android clipboard for changes -> push with ?relay=1 so all peers receive it.
  CURRENT="$(termux-clipboard-get 2>/dev/null || true)"
  if [ -n "$CURRENT" ]; then
    CUR_HASH="$(hash_text "$CURRENT")"
    if [ "$CUR_HASH" != "$LAST_LOCAL_HASH" ]; then
      LAST_LOCAL_HASH="$CUR_HASH"
      NOW_MS=$(( $(date +%s) * 1000 ))
      printf '%s' "$CURRENT" | curl -fsS -m 8 -o /dev/null \
        -X POST \
        -H "X-Magic-Clipboard: 1" \
        -H "X-Clip-Relay: 1" \
        -H "X-Clip-Device: $DEVICE_NAME" \
        -H "Content-Type: text/plain; charset=utf-8" \
        "${AUTH_ARGS[@]}" \
        --data-binary @- \
        "${PEER}/v1/clip?kind=text&at=${NOW_MS}&relay=1" || true
    fi
  fi

  # 2. Pull newest text clip from peer -> apply locally if changed.
  HEADERS_FILE="$(mktemp)"
  BODY_FILE="$(mktemp)"
  HTTP_CODE="$(curl -sS -m 8 -D "$HEADERS_FILE" -o "$BODY_FILE" -w '%{http_code}' \
    -H "X-Magic-Clipboard: 1" \
    "${AUTH_ARGS[@]}" \
    "${PEER}/v1/clip/latest" 2>/dev/null || echo "000")"

  if [ "$HTTP_CODE" = "200" ]; then
    KIND="$(grep -i '^X-Clip-Kind:' "$HEADERS_FILE" | head -1 | cut -d' ' -f2- | tr -d '\r\n')"
    REMOTE_SHA="$(grep -i '^X-Clip-Sha256:' "$HEADERS_FILE" | head -1 | cut -d' ' -f2- | tr -d '\r\n')"
    if [ "$KIND" = "text" ] && [ -n "$REMOTE_SHA" ] && [ "$REMOTE_SHA" != "$LAST_REMOTE_SHA" ]; then
      REMOTE_TEXT="$(cat "$BODY_FILE")"
      REMOTE_HASH="$(hash_text "$REMOTE_TEXT")"
      LAST_REMOTE_SHA="$REMOTE_SHA"
      if [ "$REMOTE_HASH" != "$LAST_LOCAL_HASH" ]; then
        printf '%s' "$REMOTE_TEXT" | termux-clipboard-set
        LAST_LOCAL_HASH="$REMOTE_HASH"
      fi
    fi
  fi
  rm -f "$HEADERS_FILE" "$BODY_FILE"

  sleep "$POLL"
done
