#!/usr/bin/env bash
# Non-destructive macOS pf UID filtering check.
set -u
[[ $EUID -eq 0 ]] || { echo "must run as root: sudo bash $0"; exit 2; }
[[ "$(uname)" == "Darwin" ]] || { echo "macOS only"; exit 2; }

USER_NAME="pfverify_$RANDOM"
ANCHOR="pfverify"
ANCHOR_FILE="/etc/pf.anchors/$ANCHOR"
CONF_FILE="/etc/pf.$ANCHOR.conf"

cleanup() {
  echo
  echo "--- cleanup ---"
  pfctl -a "$ANCHOR" -F all 2>/dev/null || true
  rm -f "$ANCHOR_FILE" "$CONF_FILE"
  if id "$USER_NAME" >/dev/null 2>&1; then dscl . -delete "/Users/$USER_NAME" 2>/dev/null || true; fi
  pfctl -f /etc/pf.conf 2>/dev/null || true
}
trap cleanup EXIT

echo "=== KEYRING pf-user verification ==="
NEXT_UID=$(dscl . -list /Users UniqueID | awk '{print $2}' | sort -n | tail -1)
NEW_UID=$(( NEXT_UID + 1 ))
dscl . -create "/Users/$USER_NAME" >/dev/null
dscl . -create "/Users/$USER_NAME" UserShell /bin/sh >/dev/null
dscl . -create "/Users/$USER_NAME" UniqueID "$NEW_UID" >/dev/null
dscl . -create "/Users/$USER_NAME" PrimaryGroupID 20 >/dev/null
echo "[1/4] created throwaway user $USER_NAME uid=$NEW_UID"

if sudo -u "$USER_NAME" curl -fsS -m 5 -o /dev/null https://example.com/ 2>/dev/null; then
  echo "[2/4] baseline OK"
else
  echo "[2/4] baseline FAILED: test user cannot reach example.com before pf rules"
  exit 1
fi

cat > "$ANCHOR_FILE" <<EOF
block drop out quick proto tcp from any to any user $NEW_UID
block drop out quick proto udp from any to any user $NEW_UID
EOF
cat > "$CONF_FILE" <<EOF
anchor "$ANCHOR"
load anchor "$ANCHOR" from "$ANCHOR_FILE"
EOF
pfctl -f "$CONF_FILE" >/dev/null 2>&1
pfctl -E >/dev/null 2>&1 || true
echo "[3/4] loaded pf anchor blocking uid=$NEW_UID"

if sudo -u "$USER_NAME" curl -fsS -m 7 -o /dev/null https://example.com/ 2>/dev/null; then
  echo "FAIL: pf did not block the throwaway uid"
  exit 1
fi

echo "PASS: macOS pf uid filtering works on this machine"
