#!/usr/bin/env bash
# One-time macOS bootstrap for KEYRING strict CLI gating.
set -u
[[ $EUID -eq 0 ]] || { echo "must run as root: sudo bash $0"; exit 2; }
[[ "$(uname)" == "Darwin" ]] || { echo "macOS only"; exit 2; }

INVOKING_USER="${SUDO_USER:-${USER:-}}"
[[ -n "$INVOKING_USER" && "$INVOKING_USER" != "root" ]] || {
  echo "could not determine invoking user. run: sudo SUDO_USER=\$USER bash $0"
  exit 1
}
id "$INVOKING_USER" >/dev/null 2>&1 || { echo "user not found: $INVOKING_USER"; exit 1; }

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC_HELPER="$REPO_DIR/bin/keyring-helper"
DST_HELPER="/usr/local/libexec/keyring-helper"
SUDOERS_FILE="/etc/sudoers.d/keyring"
JAIL_USER="keyring-jail"
JAIL_GROUP="keyring-jail"
PROXY_USER="keyring-proxy"
PROXY_GROUP="keyring-proxy"
STATE_GROUP="keyring-state"

echo "==> KEYRING bootstrap"
echo "    invoking user: $INVOKING_USER"
echo "    repo:          $REPO_DIR"

mkdir -p /usr/local/libexec
install -m 0755 -o root -g wheel "$SRC_HELPER" "$DST_HELPER"
echo "    installed:     $DST_HELPER"

tmp_sudoers=$(mktemp)
cat > "$tmp_sudoers" <<EOF
# Installed by KEYRING. Lets $INVOKING_USER invoke only the KEYRING helper without a password.
$INVOKING_USER ALL=(root) NOPASSWD: $DST_HELPER
EOF
chmod 440 "$tmp_sudoers"
visudo -c -f "$tmp_sudoers" >/dev/null || { rm -f "$tmp_sudoers"; echo "sudoers validation failed"; exit 1; }
mv "$tmp_sudoers" "$SUDOERS_FILE"
echo "    installed:     $SUDOERS_FILE"

create_user() {
  local u="$1" g="$2" rn="$3"
  if id "$u" >/dev/null 2>&1; then echo "    user exists:   $u"; return 0; fi
  local next_uid next_gid new_uid new_gid
  next_uid=$(dscl . -list /Users UniqueID | awk '{print $2}' | sort -n | tail -1)
  next_gid=$(dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | sort -n | tail -1)
  new_uid=$(( next_uid + 1 ))
  new_gid=$(( next_gid + 1 ))
  dscl . -create "/Groups/$g" >/dev/null
  dscl . -create "/Groups/$g" PrimaryGroupID "$new_gid" >/dev/null
  dscl . -create "/Groups/$g" RealName "$rn" >/dev/null
  dscl . -create "/Users/$u" >/dev/null
  dscl . -create "/Users/$u" UserShell /bin/sh >/dev/null
  dscl . -create "/Users/$u" RealName "$rn" >/dev/null
  dscl . -create "/Users/$u" UniqueID "$new_uid" >/dev/null
  dscl . -create "/Users/$u" PrimaryGroupID "$new_gid" >/dev/null
  dscl . -create "/Users/$u" NFSHomeDirectory /var/empty >/dev/null
  echo "    created user:  $u"
}
ensure_group() {
  local g="$1" rn="$2"
  if dscl . -read "/Groups/$g" >/dev/null 2>&1; then echo "    group exists:  $g"; return 0; fi
  local next_gid new_gid
  next_gid=$(dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | sort -n | tail -1)
  new_gid=$(( next_gid + 1 ))
  dscl . -create "/Groups/$g" >/dev/null
  dscl . -create "/Groups/$g" PrimaryGroupID "$new_gid" >/dev/null
  dscl . -create "/Groups/$g" RealName "$rn" >/dev/null
  echo "    created group: $g"
}
create_user "$JAIL_USER" "$JAIL_GROUP" "KEYRING jailed processes"
create_user "$PROXY_USER" "$PROXY_GROUP" "KEYRING egress proxy"

# Dedicated group for shared-state writers (the proxy + the operator). Kept SEPARATE from
# keyring-proxy so the operator can write state without gaining read access to proxy.env (Slack
# tokens) or the CA key, which stay owned by keyring-proxy. keyring-jail is in neither group.
ensure_group "$STATE_GROUP" "KEYRING shared state writers"
dscl . -merge "/Groups/$STATE_GROUP" GroupMembership "$PROXY_USER" >/dev/null 2>&1 || true
dscl . -merge "/Groups/$STATE_GROUP" GroupMembership "$INVOKING_USER" >/dev/null 2>&1 || true
dscacheutil -flushcache 2>/dev/null || true

mkdir -p /usr/local/bin
if [[ ! -e /usr/local/bin/keyring || -L /usr/local/bin/keyring ]]; then
  ln -sf "$REPO_DIR/bin/keyring" /usr/local/bin/keyring
  echo "    symlink:       /usr/local/bin/keyring"
else
  echo "    warning:       /usr/local/bin/keyring exists and was left unchanged"
fi

install -d -m 755 -o root -g wheel /usr/local/lib/keyring
install -d -m 755 -o root -g wheel /usr/local/lib/keyring/bin
install -d -m 755 -o root -g wheel /usr/local/lib/keyring/src
install -d -m 755 -o root -g wheel /usr/local/lib/keyring/public
install -m 755 -o root -g wheel "$REPO_DIR/bin/keyring" /usr/local/lib/keyring/bin/keyring
# Copy src/ preserving subdirectories (e.g. src/extract/) — a flat *.js glob would silently drop
# the extractors, and the inspecting proxy would then fail-closed (block) on every guarded request.
while IFS= read -r d; do
  install -d -m 755 -o root -g wheel "/usr/local/lib/keyring/src/$d"
done < <(cd "$REPO_DIR/src" && find . -type d ! -name . | sed 's|^\./||')
while IFS= read -r f; do
  install -m 644 -o root -g wheel "$REPO_DIR/src/$f" "/usr/local/lib/keyring/src/$f"
done < <(cd "$REPO_DIR/src" && find . -type f -name '*.js' | sed 's|^\./||')
[[ -f "$REPO_DIR/public/dashboard.html" ]] && install -m 644 -o root -g wheel "$REPO_DIR/public/dashboard.html" /usr/local/lib/keyring/public/dashboard.html
echo "    bundled:       /usr/local/lib/keyring"

# State dir + file: writable by root and the keyring-state group only (the proxy and the operator),
# never by the sandboxed keyring-jail agent, which must not be able to tamper with KEYRING's own
# access rules or approvals. The dir is setgid so atomic-write temp/lock files inherit keyring-state.
install -d -m 2770 -o root -g "$STATE_GROUP" /var/lib/keyring
if [[ ! -f /var/lib/keyring/state.json ]]; then
  install -m 0660 -o root -g "$STATE_GROUP" /dev/null /var/lib/keyring/state.json
else
  chgrp "$STATE_GROUP" /var/lib/keyring/state.json 2>/dev/null || true
  chmod 0660 /var/lib/keyring/state.json 2>/dev/null || true
fi
touch /var/log/keyring-helper.log
chmod 644 /var/log/keyring-helper.log

echo
echo "KEYRING installed."
echo
echo "  IMPORTANT: open a NEW terminal session (or log out and back in) before running any"
echo "  'keyring' commands — your shell must pick up the new keyring-state group membership."
echo "  Until then the CLI cannot write the shared state at /var/lib/keyring/state.json and will"
echo "  fail with a permission error (it will NOT silently use a local file)."
echo
echo "Next:"
echo "  keyring jail up"
echo "  keyring gate add --name railway"
echo "  keyring gate install --name railway"
