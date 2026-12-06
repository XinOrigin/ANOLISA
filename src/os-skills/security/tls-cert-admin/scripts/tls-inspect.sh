#!/usr/bin/env bash
# Wrapper entrypoint for tls-cert-admin operational diagnostics.
# Resolves symlinks portably and delegates safely to tls_diagnose.py with zero eval.

set -euo pipefail
unset CDPATH

SOURCE="${BASH_SOURCE[0]}"
HOPS=0
while [ -L "$SOURCE" ]; do
    HOPS=$((HOPS + 1))
    if [ "$HOPS" -gt 40 ]; then
        printf 'error: too many levels of symbolic links resolving %s\n' "${BASH_SOURCE[0]}" >&2
        exit 1
    fi
    DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
    TARGET="$(readlink "$SOURCE")"
    case "$TARGET" in
        /*) SOURCE="$TARGET" ;;
        *) SOURCE="$DIR/$TARGET" ;;
    esac
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
DIAGNOSE_PY="$SCRIPT_DIR/tls_diagnose.py"
PYTHON_BIN="${TLS_ADMIN_PYTHON:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    printf 'error: python3 runtime not found (%s); install Python 3 or set TLS_ADMIN_PYTHON\n' "$PYTHON_BIN" >&2
    exit 1
fi

if [ ! -f "$DIAGNOSE_PY" ]; then
    printf 'error: missing helper script: %s\n' "$DIAGNOSE_PY" >&2
    exit 1
fi

exec "$PYTHON_BIN" -B "$DIAGNOSE_PY" "$@"
