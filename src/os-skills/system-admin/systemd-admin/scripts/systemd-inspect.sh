#!/usr/bin/env bash
# Read-only systemd diagnostic wrapper for the systemd-admin operational skill.
set -euo pipefail

# Clear CDPATH before any cd so relative paths resolve deterministically.
unset CDPATH

SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
    DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
    TARGET="$(readlink "$SOURCE")"
    case "$TARGET" in
        /*) SOURCE="$TARGET" ;;
        *) SOURCE="$DIR/$TARGET" ;;
    esac
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
DIAGNOSE_PY="$SCRIPT_DIR/systemd_diagnose.py"

if [ ! -f "$DIAGNOSE_PY" ]; then
    printf 'error: missing helper script: %s\n' "$DIAGNOSE_PY" >&2
    exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    printf 'error: python3 interpreter not found (%s)\n' "$PYTHON_BIN" >&2
    exit 127
fi

exec "$PYTHON_BIN" -B "$DIAGNOSE_PY" "$@"
