#!/usr/bin/env python3
"""Publish only a checked, owner-submitted ESPECTRO pack into the v2 channel."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

LEGACY_SHA = "5f49be7c5346e5f92b0b79e155300b33f651c765adf198877c8fbf0391ab34e9"
MAX_BYTES = 80 * 1024 * 1024
FIRST_VERSION = 14
PUBLIC = Path("release/update-public-v2.pem")
REQUEST = Path("publish-request.json")
MANIFEST = Path("manifest-v2.json")
SHA = re.compile(r"^[0-9a-f]{64}$")

def fail(message):
    raise SystemExit(message)

def duplicate_safe(pairs):
    result = {}
    for name, val in pairs:
        if name in result:
            fail("Duplicate JSON field")
        result[name] = val
    return result

def parse(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        fail("Missing or oversized JSON")
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=duplicate_safe)
    except (ValueError, UnicodeError):
        fail("Malformed JSON")

def verify_fields(data, signature=False):
    names = {"version", "file", "size", "sha256", "signature"} if signature else {"version", "size", "sha256"}
    if not isinstance(data, dict) or set(data) != names:
        fail("Unexpected JSON fields")
    if type(data["version"]) is not int or not FIRST_VERSION <= data["version"] <= 1_000_000:
        fail("Invalid version")
    if type(data["size"]) is not int or not 40 <= data["size"] <= MAX_BYTES:
        fail("Invalid size")
    if not isinstance(data["sha256"], str) or not SHA.fullmatch(data["sha256"]):
        fail("Invalid digest")
    if signature and data["file"] != file_name(data["version"]):
        fail("Noncanonical filename")

def file_name(version):
    return f"Espectro-{version}.pck"

def payload(doc):
    return f"{doc['version']}\n{doc['file']}\n{doc['size']}\n{doc['sha256']}\n".encode("ascii")

def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def verify_pck(doc):
    p = Path("packs") / doc["file"]
    if p.is_symlink() or not p.is_file() or p.stat().st_size != doc["size"]:
        fail("Missing pack or unexpected size")
    with p.open("rb") as f:
        # Godot's PCK header, not an executable or archive.
        if f.read(4) != b"GDPC":
            fail("Not a Godot PCK")
    if sha256(p) != doc["sha256"]:
        fail("Pack SHA256 mismatch")
    return p

def openssl(*args, stdin=None):
    # Private key, if provided, travels through the child process stdin only.
    # No secret material is written to disk or emitted to logs.
    try:
        return subprocess.run(["openssl", *map(str, args)], input=stdin, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        fail("Cryptographic verification or signing failed")

def verify_signed(doc, work):
    verify_fields(doc, signature=True)
    try:
        sig = base64.b64decode(doc["signature"], validate=True)
    except (ValueError, TypeError):
        fail("Invalid signature base64")
    if len(sig) != 384:
        fail("Invalid RSA3072 signature length")
    message = work / "payload"
    sigfile = work / "signature"
    message.write_bytes(payload(doc))
    sigfile.write_bytes(sig)
    openssl("dgst", "-sha256", "-verify", PUBLIC, "-signature", sigfile, message)

def main():
    old = Path("manifest.json")
    if old.is_symlink() or not old.is_file() or sha256(old) != LEGACY_SHA:
        fail("Legacy manifest differs from the frozen 1.3 channel")
    if PUBLIC.is_symlink() or not PUBLIC.is_file():
        fail("Trusted v2 public key not present")
    request = parse(REQUEST)
    verify_fields(request)
    doc = {**request, "file": file_name(request["version"])}
    verify_pck(doc)
    with tempfile.TemporaryDirectory(prefix="espectro-sign-public-") as temp:
        work = Path(temp)
        if MANIFEST.exists():
            current = parse(MANIFEST)
            verify_signed(current, work)
            verify_pck(current)
            if doc["version"] < current["version"]:
                fail("Downgrade rejected")
            if doc["version"] == current["version"]:
                if all(doc[k] == current[k] for k in doc):
                    print(f"Version {doc['version']} already active; no change")
                    return
                fail("Version already active with different digest")
        elif doc["version"] != FIRST_VERSION:
            fail("First publication must be version 14")
        key = os.environ.pop("ESPECTRO_SIGNING_KEY_V2", "")
        if not key.strip():
            fail("Signing secret unavailable")
        message = work / "payload"
        message.write_bytes(payload(doc))
        sig = openssl("dgst", "-sha256", "-sign", "/dev/stdin", message, stdin=key.encode())
        if len(sig) != 384:
            fail("Wrong signing key: RSA3072 required")
        doc["signature"] = base64.b64encode(sig).decode("ascii")
        verify_signed(doc, work)  # rejects a mismatched secret vs pinned public key
        tmp = Path("manifest-v2.json.tmp")
        if tmp.is_symlink():
            fail("Unsafe output path")
        with tmp.open("x", encoding="utf-8") as f:
            f.write(json.dumps(doc, ensure_ascii=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, MANIFEST)
        print(f"Signed version {doc['version']}, SHA256 {doc['sha256']}")

def check_key():
    if PUBLIC.is_symlink() or not PUBLIC.is_file():
        fail("Trusted v2 public key not present")
    key = os.environ.pop("ESPECTRO_SIGNING_KEY_V2", "")
    if not key.strip():
        fail("Signing secret unavailable")
    with tempfile.TemporaryDirectory(prefix="espectro-keycheck-public-") as temp:
        work = Path(temp)
        message = work / "challenge"
        signed = work / "signature"
        message.write_bytes(b"ESPECTRO v2 key check\n" + os.urandom(32))
        sig = openssl("dgst", "-sha256", "-sign", "/dev/stdin", message, stdin=key.encode())
        if len(sig) != 384:
            fail("Wrong signing key: RSA3072 required")
        signed.write_bytes(sig)
        openssl("dgst", "-sha256", "-verify", PUBLIC, "-signature", signed, message)
    print("Signing secret corresponds to the pinned RSA3072 public key; no release activated")

if __name__ == "__main__":
    if sys.argv[1:] == ["--check-key"]:
        check_key()
    elif not sys.argv[1:]:
        main()
    else:
        fail("Invalid command")
