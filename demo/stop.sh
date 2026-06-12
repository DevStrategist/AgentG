#!/usr/bin/env bash
# Stop the KEYRING proxy + dashboard started by setup.sh.
pkill -f "bin/keyring serve" 2>/dev/null
pkill -f "keyring proxy" 2>/dev/null
echo "KEYRING proxy + dashboard stopped."
