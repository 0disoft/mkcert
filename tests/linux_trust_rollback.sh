#!/usr/bin/env bash
# Usage on Linux with user/mount namespaces: bash tests/linux_trust_rollback.sh /path/to/mkcert
set -euo pipefail

export MKCERT_TEST_BINARY
MKCERT_TEST_BINARY=$(realpath -- "${1:?provide a built mkcert binary}")
test -x "$MKCERT_TEST_BINARY"
scratch=$(mktemp -d --tmpdir mkcert-trust-rollback.XXXXXX)
trap 'rm -rf -- "$scratch"' EXIT

export MKCERT_TEST_STATE="$scratch"
export CAROOT="$scratch/ca" SSL_CERT_FILE="$scratch/bundle.pem" SSL_CERT_DIR="$scratch/empty-roots"
mkdir "$scratch/anchors" "$scratch/bin" "$SSL_CERT_DIR"
: > "$SSL_CERT_FILE"
(
    cd "$scratch"
    TRUST_STORES=none "$MKCERT_TEST_BINARY" -ecdsa localhost
)

cat > "$scratch/bin/update-ca-certificates" <<'REFRESH'
#!/bin/sh
set -eu
{
    for anchor in /usr/local/share/ca-certificates/*.crt; do
        [ -f "$anchor" ] || continue
        cat "$anchor"
    done
} > "$SSL_CERT_FILE.next"
mv -- "$SSL_CERT_FILE.next" "$SSL_CERT_FILE"
if [ -e "$MKCERT_TEST_STATE/fail-refresh" ]; then
    rm -f -- "$MKCERT_TEST_STATE/fail-refresh"
    echo "fixture failed after writing the trust bundle" >&2
    exit 1
fi
REFRESH
chmod +x "$scratch/bin/update-ca-certificates"

mkdir "$scratch/native-bin" "$scratch/native-certs" "$scratch/no-hooks"
cat > "$scratch/native-bin/update-ca-certificates" <<'NATIVE'
#!/bin/sh
set -eu
exec /usr/sbin/update-ca-certificates \
    --etccertsdir "$MKCERT_TEST_STATE/native-certs" \
    --hooksdir "$MKCERT_TEST_STATE/no-hooks"
NATIVE
chmod +x "$scratch/native-bin/update-ca-certificates"

# Bind a test-only anchor directory inside a private mount namespace.
# Hosted runners can run this as root when unprivileged namespaces are disabled.
namespace=(--mount --propagation private)
if [[ $(id -u) != 0 ]]; then
    namespace=(--user --map-root-user "${namespace[@]}")
fi
unshare "${namespace[@]}" bash -eu <<'NAMESPACE'
mount --bind "$MKCERT_TEST_STATE/anchors" /usr/local/share/ca-certificates
export PATH="$MKCERT_TEST_STATE/bin:$PATH" TRUST_STORES=system
python3 -I - <<'PY'
import json
import os
from pathlib import Path
import subprocess

binary = os.environ["MKCERT_TEST_BINARY"]
marker = Path(os.environ["MKCERT_TEST_STATE"]) / "fail-refresh"

def run(*flags, expected_exit=0):
    result = subprocess.run([binary, *flags], capture_output=True, text=True)
    assert result.returncode == expected_exit, result
    return result

def expect_state(registered, trusted=None):
    stores = json.loads(run("-status", "-json").stdout)["stores"]
    assert len(stores) == 1 and stores[0]["store"] == "system", stores
    assert stores[0]["registered"] == registered, stores
    if trusted is not None:
        assert stores[0]["trusted"] == trusted, stores

def fail_refresh(flag):
    marker.touch()
    result = run(flag, expected_exit=1)
    assert "fixture failed after writing the trust bundle" in result.stderr, result
    assert not marker.exists()

fail_refresh("-install")
expect_state(False, False)
run("-install")
expect_state(True, True)
fail_refresh("-uninstall")
expect_state(True, True)

# Simulate stale trust with a pre-existing anchor. A failed install must keep it.
Path(os.environ["SSL_CERT_FILE"]).write_bytes(b"")
expect_state(True, False)
fail_refresh("-install")
expect_state(True)
run("-uninstall")
expect_state(False, False)
print("Linux trust rollback verified for install and uninstall")

# Use the distribution's updater with the same private anchor directory and
# redirect the generated bundle and symlinks to test-only paths.
scratch = Path(os.environ["MKCERT_TEST_STATE"])
native = scratch / "native-certs"
os.environ["PATH"] = str(scratch / "native-bin") + os.pathsep + os.environ["PATH"]
os.environ["SSL_CERT_FILE"] = str(native / "ca-certificates.crt")
os.environ["SSL_CERT_DIR"] = str(native)
run("-install")
expect_state(True, True)
run("-uninstall")
expect_state(False, False)
print("Linux trust verified with the native certificate updater")
PY
NAMESPACE
