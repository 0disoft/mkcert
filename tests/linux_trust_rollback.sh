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
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess

binary = os.environ["MKCERT_TEST_BINARY"]
marker = Path(os.environ["MKCERT_TEST_STATE"]) / "fail-refresh"

def run(*flags, expected_exit=0, env=None):
    result = subprocess.run([binary, *flags], capture_output=True, text=True, env=env)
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

os.environ["XDG_DATA_HOME"] = str(scratch / "user-data")
old = Path(os.environ["CAROOT"])
next_ca = scratch / "next-ca"
old_hash = json.loads(run("-status", "-json").stdout)["ca"]["fingerprint_sha256"]
trust_old = ("-trust-ca", str(old / "rootCA.pem"), "-sha256", old_hash, "-json")
public = lambda result: json.loads(result.stdout)["stores"]
assert public(run("-plan", *trust_old))[0]["state"] == "would_register"
assert not (scratch / "user-data" / "mkcert-trust").exists()
run("-install")
assert not public(run(*trust_old))[0]["owned"]
assert public(run("-untrust-ca", old_hash, "-json")) == []
expect_state(True, True)
run("-uninstall")

receiver_env = dict(os.environ, CAROOT=str(scratch / "receiver-without-signing-key"))
assert public(run(*trust_old, env=receiver_env))[0]["owned"]
assert not (scratch / "receiver-without-signing-key").exists()
assert public(run("-plan", "-untrust-ca", old_hash, "-json"))[0]["state"] == "would_remove"
other_env = dict(os.environ, CAROOT=str(scratch / "unrelated"))
run("-ecdsa", "-install", env=other_env)

# Fail a trust refresh after the next CA is pinned, then resume using the
# same CA. The fixture refresh uses the namespace's private anchor directory.
native_path = os.environ["PATH"]
os.environ["PATH"] = str(scratch / "bin") + os.pathsep + native_path
marker.touch()
prepare = ("-rotate-ca", "prepare", "-json")
pending = json.loads(run(*prepare, "-ecdsa", "-next-caroot", str(next_ca), expected_exit=1).stdout)
assert pending["phase"] == "preparing" and pending["next_fingerprint_sha256"]
assert run("-CAROOT").stdout.strip() == str(old)
os.environ["PATH"] = native_path
ready = json.loads(run(*prepare).stdout)
assert ready["phase"] == "prepared"
assert ready["next_fingerprint_sha256"] == pending["next_fingerprint_sha256"]
next_hash = ready["next_fingerprint_sha256"]
assert run("-CAROOT").stdout.strip() == str(old)
run("-export-ca", "-cert-file", str(next_ca / "rootCA.pem"), expected_exit=1)
assert json.loads(run("-status", "-json", env=dict(os.environ, CAROOT=str(next_ca))).stdout)["stores"][0]["trusted"]
expect_state(False, True)

def rotation_status(*flags, expected_exit=0):
    return json.loads(run("-rotate-ca", "status", "-json", *flags, expected_exit=expected_exit).stdout)

def check_bundle(phase, *hashes):
    bundle = json.loads(run("-export-ca", "-overlap", "-json").stdout)
    assert bundle["rotation_phase"] == phase, bundle
    assert [(row["fingerprint_sha256"], row["active"]) for row in bundle["certificates"]] == [
        (sha, i == 0) for i, sha in enumerate(hashes)
    ], bundle
    pem = bundle["pem"]
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, flags=re.S)
    assert [hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest() for block in blocks] == list(hashes)
    assert pem.count("-----BEGIN ") == len(hashes), pem

def live_store(status, role, root_hash, registered, trusted, ownership):
    report = next(ca for ca in status["live_trust"] if ca["role"] == role)
    assert report["state"] == "checked" and report["fingerprint_sha256"] == root_hash, report
    row, = report["stores"]
    assert (row["store"], row["scope"]) == ("system", "system_administrator"), row
    assert (row["registered"], row["trusted"], row["ownership"]) == (registered, trusted, ownership), row

assert "live_trust" not in rotation_status()
status = rotation_status("-check-trust")
assert status["phase"] == "prepared"
live_store(status, "old", old_hash, True, True, "owned")
live_store(status, "next", next_hash, True, True, "owned")
check_bundle("prepared", old_hash, next_hash)

out_flags = ("-cert-file", str(scratch / "rotation.pem"), "-key-file", str(scratch / "rotation-key.pem"), "-ecdsa", "localhost")
assert json.loads(run("-ensure", "-json", *out_flags).stdout)["action"] == "created"
run("-rotate-ca", "activate")
assert run("-CAROOT").stdout.strip() == str(next_ca)
check_bundle("active", next_hash, old_hash)
run("-export-ca", "-cert-file", str(old / "rootCA.pem"), expected_exit=1)
assert json.loads(run("-plan", "-json", *out_flags).stdout)["reason_code"] == "signer_changed"
assert json.loads(run("-ensure", "-json", *out_flags).stdout)["action"] == "renewed"
subprocess.run(["openssl", "verify", "-CAfile", str(next_ca / "rootCA.pem"), str(scratch / "rotation.pem")], check=True)
run("-rotate-ca", "rollback")
assert run("-CAROOT").stdout.strip() == str(old)
run("-rotate-ca", "retire", "-sha256", old_hash, expected_exit=1)
run("-rotate-ca", "activate")
run("-rotate-ca", "retire", "-sha256", "0" * 64, expected_exit=1)

retire = ("-rotate-ca", "retire", "-sha256", old_hash, "-json")
os.environ["PATH"] = str(scratch / "bin") + os.pathsep + native_path
marker.touch()
assert json.loads(run(*retire, expected_exit=1).stdout)["phase"] == "retiring"
interrupted = rotation_status()["retirement"]["stores"]
assert [row["disposition"] for row in interrupted] == ["recheck_required"], interrupted
check_bundle("retiring", next_hash)
run("-rotate-ca", "rollback", expected_exit=1)
os.environ["PATH"] = native_path
retired = json.loads(run(*retire).stdout)
assert retired["phase"] == "retired" and retired["trust"]["stores"][0]["state"] == "removed"
status = rotation_status("-check-trust")
assert status["phase"] == "retired"
assert [row["disposition"] for row in status["retirement"]["stores"]] == ["removed"], status
assert rotation_status()["retirement"] == status["retirement"] == retired["retirement"]
live_store(status, "old", old_hash, False, False, "unrecorded")
live_store(status, "next", next_hash, True, True, "owned")
check_bundle("retired", next_hash)
assert run("-CAROOT").stdout.strip() == str(next_ca)
assert (old / "rootCA-key.pem").is_file()
assert all(s["trusted"] for s in json.loads(run("-status", "-json", env=other_env).stdout)["stores"])
assert public(run("-untrust-ca", old_hash, "-json")) == []
assert public(run("-untrust-ca", next_hash, "-json"))[0]["state"] == "removed"

# The unrelated root was installed with the legacy command and has no
# ownership receipt. It must survive retirement if later used as the old CA.
os.environ["CAROOT"] = other_env["CAROOT"]
legacy_hash = json.loads(run("-status", "-json").stdout)["ca"]["fingerprint_sha256"]
legacy_next = scratch / "legacy-next"
ready = json.loads(run(*prepare, "-ecdsa", "-next-caroot", str(legacy_next)).stdout)
run("-rotate-ca", "activate")
run("-rotate-ca", "retire", "-sha256", legacy_hash)
status = rotation_status("-check-trust")
assert status["phase"] == "retired"
assert [row["disposition"] for row in status["retirement"]["stores"]] == ["preserved_existing"], status
live_store(status, "old", legacy_hash, False, True, "unrecorded")
assert public(run("-untrust-ca", ready["next_fingerprint_sha256"], "-json"))[0]["state"] == "removed"
print("Public trust ownership, interrupted CA rotation and preservation of an unowned CA verified")
PY
NAMESPACE
