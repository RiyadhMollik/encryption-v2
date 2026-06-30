#!/usr/bin/env python3
"""
crypt.py — Encrypt a Python codebase into runnable encrypted stubs.
            Source code is protected; files run anywhere without authentication.

How it works:
  - Each .py file is encrypted with AES-256-CBC using a random content_key.
  - The content_key is stored twice in the file:
      1. "run part":  encrypted with a key derived from APP_RUN_KEY (for running)
      2. "dec part":  encrypted with PBKDF2(password + license_secret) (for decrypting)
  - RUNNING an encrypted file requires NO password and NO license.
    The file can be distributed and run on any machine.
  - DECRYPTING (restoring source) requires BOTH password + license via `crypt.py decrypt`.
  - The license is bound to the machine that encrypted the file (hardware ID).
  - The password is NEVER stored in .env — it is needed only for encrypt/decrypt.
  - The encrypted file IS a valid Python file — running it decrypts in memory
    and exec()s the source.  Output is 100% identical to the original file.

Usage:
    python crypt.py genenv [target_dir]        # generate .env (license only)
    python crypt.py encrypt /path/to/project   # encrypt (needs .env + password)
    python crypt.py decrypt /path/to/project   # decrypt (needs .env + password)
    python crypt.py encrypt myfile.py          # single file
    python crypt.py encrypt /path --ext .py .pyw

Requirements:
    pip install cryptography
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import os
import re
import secrets
import shutil
import struct
import time
import zlib
import sys
import uuid
import platform
import subprocess
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import padding as _padding, hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    print("Missing dependency. Run: pip install cryptography")
    sys.exit(1)


# ── Constants ─────────────────────────────────────────────────────────────────

MAGIC        = "PYCRPT08"     # current version: key from license (machine-bound), no hardcoded key
OLD_MAGIC_07 = "PYCRPT07"     # legacy: had hardcoded APP_RUN_KEY in file (insecure)
OLD_MAGIC_06 = "PYCRPT06"     # legacy: needs password+license to run
OLD_MAGIC    = "PYCRPT05"     # legacy: hardcoded stub key
LIC_MAGIC    = b"LICENCE1"   # license file magic (8 bytes)
TOK_MAGIC    = b"TOKGRANT"   # access token magic (8 bytes)
APP_KEY      = b"crypt.py-license-v1-2026"  # HMAC key for license tamper detection
LEGACY_STUB_KEY = b"crypt.py-stub-v1-2026"  # ONLY for decrypting legacy PYCRPT05 files
LEGACY_RUN_KEY  = b"crypt.py-run-key-v1-2026"  # ONLY for decrypting legacy PYCRPT07 files
TOK_TTL      = 600            # default token lifetime: 10 minutes (seconds)
IV_SIZE      = 16
KEY_SIZE     = 32
SALT_SIZE    = 32
LIC_SECRET_SIZE = 32
MID_SIZE     = 32
TAG_SIZE     = 32
PBKDF2_ITERS = 480_000
SKIP_DIRS    = {"__pycache__", ".git", "node_modules", ".venv", "venv", "env", ".env"}


# ── Machine ID ────────────────────────────────────────────────────────────────

def machine_id() -> bytes:
    """Return a 32-byte SHA-256 hash identifying this machine's hardware."""
    parts = [str(uuid.getnode()), platform.node()]

    # Linux: /etc/machine-id
    try:
        with open("/etc/machine-id") as f:
            parts.append(f.read().strip())
    except Exception:
        pass

    # macOS: IOPlatformUUID
    try:
        out = subprocess.check_output(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            stderr=subprocess.DEVNULL, timeout=5,
        ).decode()
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
        if m:
            parts.append(m.group(1))
    except Exception:
        pass

    # Windows: machine UUID
    try:
        out = subprocess.check_output(
            ["wmic", "csproduct", "get", "UUID"],
            stderr=subprocess.DEVNULL, timeout=5,
        ).decode()
        m = re.search(r"([0-9A-Fa-f-]{30,})", out)
        if m:
            parts.append(m.group(1))
    except Exception:
        pass

    return hashlib.sha256("|".join(parts).encode()).digest()


# ── License file operations ───────────────────────────────────────────────────
#
# License file layout (104 bytes total):
#   [0:8]    LIC_MAGIC  (8 bytes, plain text)
#   [8:40]   machine_id hash (32 bytes)
#   [40:72]  license_secret  (32 bytes — used in key derivation)
#   [72:104] HMAC-SHA256 tag (32 bytes — tamper detection)

def generate_license(path: Path) -> bytes:
    """Create a .license file bound to this machine. Returns the license_secret."""
    mid = machine_id()
    secret = secrets.token_bytes(LIC_SECRET_SIZE)
    tag = hmac.new(APP_KEY, mid + secret, hashlib.sha256).digest()
    path.write_bytes(LIC_MAGIC + mid + secret + tag)
    return secret


def load_license_secret(path: Path, check_machine: bool = False) -> bytes:
    """
    Read a .license file and return the license_secret.
    If check_machine=True, verify the machine ID matches (raises on mismatch).
    """
    raw = path.read_bytes()
    if len(raw) < 8 + MID_SIZE + LIC_SECRET_SIZE + TAG_SIZE:
        raise ValueError("Invalid license file (too short).")
    if raw[:8] != LIC_MAGIC:
        raise ValueError("Invalid license file (bad magic).")
    mid = raw[8:40]
    secret = raw[40:72]
    tag = raw[72:104]

    expected_tag = hmac.new(APP_KEY, mid + secret, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("License file tampered.")

    if check_machine:
        if mid != machine_id():
            raise ValueError("License not valid for this machine.")

    return secret


def find_license(start: Path) -> Path | None:
    """Search for .license in start dir, then walk up parent dirs, then cwd."""
    start = start.resolve()
    if start.is_file():
        start = start.parent
    # Walk up from start
    for p in [start] + list(start.parents):
        lic = p / ".license"
        if lic.exists():
            return lic
    # Check cwd
    lic = Path.cwd() / ".license"
    if lic.exists():
        return lic
    return None


# ── .env file operations ──────────────────────────────────────────────────────
#
# .env file format:
#   CRYPT_PASSWORD=<password>
#   CRYPT_LICENSE=<base64 of full license file content>
#
# The encrypted stub reads .env to get both values — no .license file needed,
# no password prompt. Machine binding still works (machine ID is in the license
# blob inside .env).

def generate_env(path: Path) -> bytes:
    """Create or merge into a .env file with ONLY the license (bound to this machine).
    The password is NEVER stored in .env — it must be provided at runtime via
    prompt or CRYPT_PASSWORD env var.  If .env already exists, updates CRYPT_LICENSE
    and removes any legacy CRYPT_PASSWORD line.  Returns the license_secret."""
    mid = machine_id()
    secret = secrets.token_bytes(LIC_SECRET_SIZE)
    tag = hmac.new(APP_KEY, mid + secret, hashlib.sha256).digest()
    lic_blob = LIC_MAGIC + mid + secret + tag
    lic_b64 = base64.b64encode(lic_blob).decode()

    if path.exists():
        existing = path.read_text(encoding="utf-8").splitlines()
        new_lines = []
        has_crypt_section = False
        license_written = False
        for line in existing:
            stripped = line.strip()
            if stripped.startswith("#") or "=" not in stripped:
                new_lines.append(line)
                continue
            key = stripped.split("=", 1)[0].strip()
            if key == "CRYPT_LICENSE":
                if not has_crypt_section:
                    new_lines.append("# ── crypt.py (encryption license) ──")
                    has_crypt_section = True
                new_lines.append(f"CRYPT_LICENSE={lic_b64}")
                license_written = True
            elif key == "CRYPT_PASSWORD":
                # Remove legacy plain-text password line — security fix
                continue
            else:
                new_lines.append(line)
        if not license_written:
            if not has_crypt_section:
                new_lines.append("")
                new_lines.append("# ── crypt.py (encryption license) ──")
            new_lines.append(f"CRYPT_LICENSE={lic_b64}")
        path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    else:
        lines = [
            "# crypt.py environment file (license only — password is prompted at runtime)",
            f"CRYPT_LICENSE={lic_b64}",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return secret


def load_env(path: Path, check_machine: bool = False) -> bytes:
    """Read a .env file, return the license_secret.
    The password is NOT stored in .env — it must be obtained separately
    (prompt or CRYPT_PASSWORD env var).  If check_machine=True, verify
    the machine ID matches."""
    lic_b64 = None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if key == "CRYPT_LICENSE":
            lic_b64 = val

    if lic_b64 is None:
        raise ValueError(".env missing CRYPT_LICENSE")

    raw = base64.b64decode(lic_b64)
    if len(raw) < 8 + MID_SIZE + LIC_SECRET_SIZE + TAG_SIZE:
        raise ValueError("Invalid license in .env (too short).")
    if raw[:8] != LIC_MAGIC:
        raise ValueError("Invalid license in .env (bad magic).")
    mid = raw[8:40]; secret = raw[40:72]; tag = raw[72:104]
    expected_tag = hmac.new(APP_KEY, mid + secret, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("License in .env tampered.")
    if check_machine and mid != machine_id():
        raise ValueError("License in .env not valid for this machine.")

    return secret


def find_env(start: Path) -> Path | None:
    """Search for .env in start dir, then walk up parent dirs, then cwd."""
    start = start.resolve()
    if start.is_file():
        start = start.parent
    for p in [start] + list(start.parents):
        envf = p / ".env"
        if envf.exists():
            return envf
    envf = Path.cwd() / ".env"
    if envf.exists():
        return envf
    return None


# ── Access token (time-limited, file-bound, cross-device) ────────────────────
#
# Token layout (base64-encoded):
#   [0:8]      TOK_MAGIC  (8 bytes)
#   [8:16]     expiry timestamp (8 bytes, big-endian uint64)
#   [16:48]    file_name_hash (32 bytes, SHA-256 of the file name)
#   [48:80]    license_secret (32 bytes)
#   [80:82]    password_length (2 bytes, big-endian uint16)
#   [82:82+N]  password (N bytes, UTF-8)
#   [82+N:82+N+32]  HMAC-SHA256 tag (32 bytes, over all preceding bytes)
#
# The token bypasses machine-ID check but:
#   - Expires after TTL (default 10 minutes)
#   - Only works for the file name it was generated for
#   - Is tamper-proof (HMAC signed)

def generate_access_token(file_path: Path, password: str, secret: bytes,
                           ttl: int = TOK_TTL) -> str:
    """Generate a time-limited, file-bound access token (base64 string).
    Works on any device — bypasses machine ID check."""
    expiry = int(time.time()) + ttl
    file_name = file_path.name
    file_hash = hashlib.sha256(file_name.encode()).digest()
    pw_bytes = password.encode("utf-8")
    pw_len = len(pw_bytes)
    body = (TOK_MAGIC
            + struct.pack(">Q", expiry)
            + file_hash
            + secret
            + struct.pack(">H", pw_len)
            + pw_bytes)
    tag = hmac.new(APP_KEY, body, hashlib.sha256).digest()
    raw = body + tag
    return base64.b64encode(raw).decode()


def verify_access_token(token: str, file_path: Path) -> tuple[str, bytes]:
    """Verify an access token and return (password, license_secret).
    Checks: magic, HMAC integrity, expiry, file name match.
    Does NOT check machine ID — token works on any device."""
    raw = base64.b64decode(token)
    if len(raw) < 8 + 8 + 32 + 32 + 2 + 32:
        raise ValueError("Invalid token (too short).")
    if raw[:8] != TOK_MAGIC:
        raise ValueError("Invalid token (bad magic).")
    body = raw[:-32]
    tag = raw[-32:]
    expected_tag = hmac.new(APP_KEY, body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Token tampered or corrupted.")
    expiry = struct.unpack(">Q", raw[8:16])[0]
    if time.time() > expiry:
        raise ValueError(f"Token expired (was valid until {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(expiry))}).")
    file_hash = raw[16:48]
    expected_hash = hashlib.sha256(file_path.name.encode()).digest()
    if not hmac.compare_digest(file_hash, expected_hash):
        raise ValueError(f"Token is not valid for this file (expected: {file_path.name}).")
    secret = raw[48:80]
    pw_len = struct.unpack(">H", raw[80:82])[0]
    password = raw[82:82 + pw_len].decode("utf-8")
    return password, secret


# ── Bootstrap templates (PYCRPT08 — key from license, no hardcoded key) ──────
#
# Two layers:
#   1. OUTER bootstrap: tiny 2-line decoder (the only readable Python in the file)
#      It zlib-decompresses a binary blob and exec()s the inner bootstrap.
#   2. INNER bootstrap: the actual decryption logic (zlib-compressed binary blob)
#      It reads .env for the license, verifies machine binding, derives the key
#      from the license_secret, decrypts the content, and exec()s the source.
#
# Security model:
#   - RUNNING an encrypted file requires the .env file (machine-bound license).
#     NO password prompt — the license is read automatically.
#     The key is derived from the license_secret (in .env), NOT from the file.
#     The file CANNOT be decrypted without the .env on the correct machine.
#   - DECRYPTING (restoring source) requires password + license via `crypt.py decrypt`.
#   - NO hardcoded keys in the file — the key comes from the machine-bound license.
#   - AI or anyone with ONLY the encrypted file cannot decrypt it.

INNER_BOOTSTRAP = '''\
import base64 as _b64,hashlib as _hl,hmac as _hm,struct as _st,sys as _sys
import os as _os,uuid as _uuid,platform as _pf,subprocess as _sp,re as _re
from pathlib import Path as _P
from cryptography.hazmat.primitives.ciphers import Cipher as _C,algorithms as _A,modes as _M
from cryptography.hazmat.backends import default_backend as _db
from cryptography.hazmat.primitives import padding as _pd
_APPKEY=b"crypt.py-license-v1-2026"
_LICMAG=b"LICENCE1"
def _mid():
 _a=[str(_uuid.getnode()),_pf.node()]
 try:
  with open("/etc/machine-id") as _f:_a.append(_f.read().strip())
 except Exception:pass
 try:
  _o=_sp.check_output(["ioreg","-rd1","-c","IOPlatformExpertDevice"],stderr=_sp.DEVNULL,timeout=5).decode()
  _m=_re.search(r'"IOPlatformUUID"\\s*=\\s*"([^"]+)"',_o)
  if _m:_a.append(_m.group(1))
 except Exception:pass
 try:
  _o=_sp.check_output(["wmic","csproduct","get","UUID"],stderr=_sp.DEVNULL,timeout=5).decode()
  _m=_re.search(r"([0-9A-Fa-f-]{{30,}})",_o)
  if _m:_a.append(_m.group(1))
 except Exception:pass
 return _hl.sha256("|".join(_a).encode()).digest()
def _fe():
 _d=_P(__file__).resolve().parent
 for _p in [_d]+list(_d.parents):
  _e=_p/".env"
  if _e.exists():return _e
 _e=_P.cwd()/".env"
 if _e.exists():return _e
 return None
_ef=_fe()
if _ef is None:print("[crypt] .env file not found.");_sys.exit(1)
_lic=None
for _l in _ef.read_text(encoding="utf-8").splitlines():
 _l=_l.strip()
 if _l.startswith("#")or"="not in _l:continue
 _k,_,_v=_l.partition("=")
 if _k.strip()=="CRYPT_LICENSE":_lic=_v.strip()
if _lic is None:print("[crypt] .env missing CRYPT_LICENSE.");_sys.exit(1)
_lr=_b64.b64decode(_lic)
if len(_lr)<104:print("[crypt] Invalid license.");_sys.exit(1)
if _lr[:8]!=_LICMAG:print("[crypt] Invalid license.");_sys.exit(1)
_lm=_lr[8:40];_ls=_lr[40:72];_lt=_lr[72:104]
_le=_hm.new(_APPKEY,_lm+_ls,_hl.sha256).digest()
if not _hm.compare_digest(_lt,_le):print("[crypt] License tampered.");_sys.exit(1)
if _lm!=_mid():print("[crypt] License not valid for this machine.");_sys.exit(1)
_r=_b64.b64decode({blob!r})
_sl=_r[0:32];_iv=_r[32:48];_tg=_r[48:80];_ck=_r[80:128]
_civ=_r[256:272];_ctg=_r[272:304];_cn=_st.unpack(">Q",_r[304:312])[0];_cct=_r[312:]
_k=_hl.sha256(_ls+_sl).digest()
if not _hm.compare_digest(_tg,_hm.new(_k,_sl+_iv+_ck,_hl.sha256).digest()):
 print("[crypt] Corrupted file.");_sys.exit(1)
_d=_C(_A.AES(_k),_M.CBC(_iv),backend=_db()).decryptor()
_p=_d.update(_ck)+_d.finalize()
_u=_pd.PKCS7(128).unpadder()
_ck=(_u.update(_p)+_u.finalize())[:32]
if not _hm.compare_digest(_ctg,_hm.new(_ck,_civ+_cct,_hl.sha256).digest()):
 print("[crypt] Corrupted content.");_sys.exit(1)
_d2=_C(_A.AES(_ck),_M.CBC(_civ),backend=_db()).decryptor()
_p2=_d2.update(_cct)+_d2.finalize()
_u2=_pd.PKCS7(128).unpadder()
_src=(_u2.update(_p2)+_u2.finalize())[:_cn]
exec(compile(_src,__file__,"exec"),{{**globals(),"__file__":__file__,"__name__":__name__,"__spec__":__spec__}})
'''

# Outer bootstrap: the only readable code in the encrypted file.
# It decompresses the binary blob and exec()s the inner bootstrap.
OUTER_BOOTSTRAP = '''\
# {magic}
import zlib,zlib as _z
exec(compile(_z.decompress({inner_blob!r}),__file__,"exec"))
'''


# ── Crypto helpers ────────────────────────────────────────────────────────────

def _derive(password: str, secret: bytes, salt: bytes) -> bytes:
    """Derive AES key from password + license_secret + salt (for decrypt path)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE,
                     salt=salt, iterations=PBKDF2_ITERS, backend=default_backend())
    return kdf.derive((password + secret.hex()).encode())


def _encrypt_bytes_v08(password: str, secret: bytes, plaintext: bytes) -> str:
    """Encrypt plaintext using PYCRPT08 dual-key format.

    Blob layout (base64-encoded):
      Run part (128 bytes):  salt_run(32) + iv_run(16) + tag_run(32) + ct_run(48)
        - content_key encrypted with SHA256(license_secret + salt_run)
        - Used for RUNNING (needs .env with machine-bound license, NO password)
        - The key comes from the license_secret, NOT from the file
      Dec part (128 bytes):  salt_dec(32) + iv_dec(16) + tag_dec(32) + ct_dec(48)
        - content_key encrypted with PBKDF2(password + license_secret, salt_dec)
        - Used for DECRYPT command (requires password + license)
      Content part:          iv_ct(16) + tag_ct(32) + sz_ct(8) + ct_ct(N)
        - source encrypted with content_key (random 32 bytes)
    """
    # 1. Generate random content key
    content_key = secrets.token_bytes(KEY_SIZE)

    # 2. Encrypt source with content_key
    iv_ct = secrets.token_bytes(IV_SIZE)
    padder_ct = _padding.PKCS7(128).padder()
    padded_ct = padder_ct.update(plaintext) + padder_ct.finalize()
    enc_ct = Cipher(algorithms.AES(content_key), modes.CBC(iv_ct), backend=default_backend()).encryptor()
    ct_ct = enc_ct.update(padded_ct) + enc_ct.finalize()
    tag_ct = hmac.new(content_key, iv_ct + ct_ct, hashlib.sha256).digest()
    content_part = iv_ct + tag_ct + struct.pack(">Q", len(plaintext)) + ct_ct

    # 3. Encrypt content_key with run key (derived from license_secret — NOT hardcoded)
    #    The license_secret is in .env (machine-bound), NOT in the file.
    #    AI or anyone with ONLY the file cannot derive this key.
    salt_run = secrets.token_bytes(SALT_SIZE)
    iv_run = secrets.token_bytes(IV_SIZE)
    run_key = hashlib.sha256(secret + salt_run).digest()
    padder_run = _padding.PKCS7(128).padder()
    padded_run = padder_run.update(content_key) + padder_run.finalize()
    enc_run = Cipher(algorithms.AES(run_key), modes.CBC(iv_run), backend=default_backend()).encryptor()
    ct_run = enc_run.update(padded_run) + enc_run.finalize()
    tag_run = hmac.new(run_key, salt_run + iv_run + ct_run, hashlib.sha256).digest()
    run_part = salt_run + iv_run + tag_run + ct_run  # 32+16+32+48 = 128 bytes

    # 4. Encrypt content_key with decrypt key (for decrypt command with password+license)
    salt_dec = secrets.token_bytes(SALT_SIZE)
    iv_dec = secrets.token_bytes(IV_SIZE)
    dec_key = _derive(password, secret, salt_dec)
    padder_dec = _padding.PKCS7(128).padder()
    padded_dec = padder_dec.update(content_key) + padder_dec.finalize()
    enc_dec = Cipher(algorithms.AES(dec_key), modes.CBC(iv_dec), backend=default_backend()).encryptor()
    ct_dec = enc_dec.update(padded_dec) + enc_dec.finalize()
    tag_dec = hmac.new(dec_key, salt_dec + iv_dec + ct_dec, hashlib.sha256).digest()
    dec_part = salt_dec + iv_dec + tag_dec + ct_dec  # 32+16+32+48 = 128 bytes

    # 5. Assemble: run_part(128) + dec_part(128) + content_part
    raw = run_part + dec_part + content_part
    return base64.b64encode(raw).decode()


def _decrypt_blob_v08(password: str, secret: bytes, blob: str) -> bytes:
    """Decrypt a PYCRPT08 blob using the decrypt path (password + license).
    Uses the 'dec part' to recover content_key, then decrypts the source.
    Same blob layout as PYCRPT07 — only the run key derivation changed."""
    raw = base64.b64decode(blob)
    # Dec part: bytes [128:256]
    salt_dec = raw[128:160]; iv_dec = raw[160:176]
    tag_dec = raw[176:208]; ct_dec = raw[208:256]
    # Content part: starts at byte 256
    iv_ct = raw[256:272]; tag_ct = raw[272:304]
    sz_ct = struct.unpack(">Q", raw[304:312])[0]; ct_ct = raw[312:]

    # Derive decrypt key from password + license_secret
    dec_key = _derive(password, secret, salt_dec)
    expected_tag = hmac.new(dec_key, salt_dec + iv_dec + ct_dec, hashlib.sha256).digest()
    if not hmac.compare_digest(tag_dec, expected_tag):
        raise ValueError("Wrong password or license.")

    # Decrypt content_key
    dec = Cipher(algorithms.AES(dec_key), modes.CBC(iv_dec), backend=default_backend()).decryptor()
    padded = dec.update(ct_dec) + dec.finalize()
    up = _padding.PKCS7(128).unpadder()
    content_key = (up.update(padded) + up.finalize())[:KEY_SIZE]

    # Verify and decrypt content
    expected_ct_tag = hmac.new(content_key, iv_ct + ct_ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag_ct, expected_ct_tag):
        raise ValueError("Content integrity check failed.")
    dec2 = Cipher(algorithms.AES(content_key), modes.CBC(iv_ct), backend=default_backend()).decryptor()
    padded2 = dec2.update(ct_ct) + dec2.finalize()
    up2 = _padding.PKCS7(128).unpadder()
    return (up2.update(padded2) + up2.finalize())[:sz_ct]


def _encrypt_bytes_v06(password: str, secret: bytes, plaintext: bytes) -> str:
    """Encrypt plaintext using PYCRPT06 format (legacy — needs password to run)."""
    salt   = secrets.token_bytes(SALT_SIZE)
    iv     = secrets.token_bytes(IV_SIZE)
    key    = _derive(password, secret, salt)
    padder = _padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).encryptor()
    ct     = enc.update(padded) + enc.finalize()
    tag    = hmac.new(key, salt + iv + ct, hashlib.sha256).digest()
    raw    = salt + iv + tag + struct.pack(">Q", len(plaintext)) + ct
    return base64.b64encode(raw).decode()


def _decrypt_blob_v06(password: str, secret: bytes, blob: str) -> bytes:
    """Decrypt a PYCRPT06 blob (legacy — single key from password+license)."""
    raw  = base64.b64decode(blob)
    salt = raw[:32]; iv = raw[32:48]; tag = raw[48:80]
    sz   = struct.unpack(">Q", raw[80:88])[0]; ct = raw[88:]
    key  = _derive(password, secret, salt)
    expected = hmac.new(key, salt + iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Wrong password or corrupted file.")
    dec    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
    padded = dec.update(ct) + dec.finalize()
    up     = _padding.PKCS7(128).unpadder()
    return (up.update(padded) + up.finalize())[:sz]


def _encrypt_stub_legacy(plaintext: bytes) -> str:
    """Encrypt the inner stub with the legacy hardcoded key (AES-256-CBC + HMAC).
    ONLY used for backward-compatible decryption of PYCRPT05 files."""
    salt = secrets.token_bytes(SALT_SIZE)
    iv   = secrets.token_bytes(IV_SIZE)
    key  = hashlib.sha256(LEGACY_STUB_KEY + salt).digest()
    padder = _padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).encryptor()
    ct     = enc.update(padded) + enc.finalize()
    tag    = hmac.new(key, salt + iv + ct, hashlib.sha256).digest()
    raw    = salt + iv + tag + struct.pack(">Q", len(plaintext)) + ct
    return base64.b64encode(raw).decode()


def _decrypt_stub_legacy(enc_b64: str) -> bytes:
    """Decrypt a legacy PYCRPT05 AES-encrypted inner stub using the old hardcoded key.
    ONLY for backward compatibility."""
    raw  = base64.b64decode(enc_b64)
    salt = raw[:32]; iv = raw[32:48]; tag = raw[48:80]
    sz   = struct.unpack(">Q", raw[80:88])[0]; ct = raw[88:]
    key  = hashlib.sha256(LEGACY_STUB_KEY + salt).digest()
    expected = hmac.new(key, salt + iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Corrupted stub (HMAC mismatch).")
    dec    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
    padded = dec.update(ct) + dec.finalize()
    up     = _padding.PKCS7(128).unpadder()
    return (up.update(padded) + up.finalize())[:sz]


# ── File-level operations ─────────────────────────────────────────────────────

def _build_encrypted_content(password: str, secret: bytes, source: bytes) -> str:
    """Build the full encrypted file content (PYCRPT08 format).
    Dual-key: run part (license_secret, no password) + decrypt part (password+license) + content.
    Two-layer: inner bootstrap (decryption logic) is zlib-compressed into a binary
    blob, then embedded in the outer bootstrap (tiny 2-line decoder).
    The run key is derived from the license_secret (machine-bound, in .env) — NOT hardcoded."""
    blob = _encrypt_bytes_v08(password, secret, source)
    inner = INNER_BOOTSTRAP.format(blob=blob)
    inner_compressed = zlib.compress(inner.encode(), 9)
    return OUTER_BOOTSTRAP.format(magic=MAGIC, inner_blob=inner_compressed)


def _extract_blob_from_stub(path: Path) -> str | None:
    """Extract the encrypted content blob from an encrypted file.
    Handles current (PYCRPT08) and legacy (PYCRPT07, PYCRPT06, PYCRPT05) formats:
      1. PYCRPT08 (current): two-layer — outer decoder + zlib-compressed inner bootstrap
      2. PYCRPT07 (legacy):  two-layer or single-layer, blob in b64decode
      3. PYCRPT06 (legacy):  single-key blob directly in bootstrap
      4. PYCRPT05 (legacy):  blob inside AES-encrypted or zlib-compressed inner stub
      5. Oldest:             plain stub with _exec('...')"""
    data = path.read_bytes()
    if not (data.startswith(f"# {MAGIC}".encode()) or
            data.startswith(f"# {OLD_MAGIC_07}".encode()) or
            data.startswith(f"# {OLD_MAGIC_06}".encode()) or
            data.startswith(f"# {OLD_MAGIC}".encode())):
        return None

    # ── PYCRPT08 and PYCRPT07: two-layer — outer decoder + zlib-compressed inner ──
    #   Also handles old PYCRPT07 (single-layer, blob directly in b64decode)
    if data.startswith(f"# {MAGIC}".encode()) or data.startswith(f"# {OLD_MAGIC_07}".encode()):
        import ast
        try:
            tree = ast.parse(data.decode("utf-8"))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and node.args):
                    continue
                arg = node.args[0]
                if not (isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes))):
                    continue
                func = node.func

                # Two-layer: _z.decompress(b'...') → zlib-compressed inner bootstrap
                is_decompress = (
                    (isinstance(func, ast.Attribute) and func.attr == "decompress") or
                    (isinstance(func, ast.Name) and func.id == "decompress")
                )
                if is_decompress and isinstance(arg.value, bytes):
                    try:
                        inner = zlib.decompress(arg.value).decode()
                        m_blob = re.search(r"_b64\.b64decode\('([A-Za-z0-9+/=]+)'\)", inner)
                        if m_blob:
                            return m_blob.group(1)
                    except Exception:
                        pass

                # Single-layer (old PYCRPT07): _b64.b64decode('...') → blob directly
                is_b64decode = (
                    (isinstance(func, ast.Attribute) and func.attr == "b64decode") or
                    (isinstance(func, ast.Name) and func.id == "b64decode")
                )
                if is_b64decode and isinstance(arg.value, str):
                    return arg.value
        except Exception:
            pass
        return None

    # ── PYCRPT06 (legacy): blob is directly embedded in the bootstrap ──
    if data.startswith(f"# {OLD_MAGIC_06}".encode()):
        import ast
        try:
            tree = ast.parse(data.decode("utf-8"))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and node.args):
                    continue
                arg = node.args[0]
                if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                    continue
                func = node.func
                is_b64decode = (
                    (isinstance(func, ast.Attribute) and func.attr == "b64decode") or
                    (isinstance(func, ast.Name) and func.id == "b64decode")
                )
                if is_b64decode:
                    return arg.value
        except Exception:
            pass
        return None

    # ── PYCRPT05 (legacy): blob is inside an AES-encrypted or zlib-compressed stub ──
    import ast
    try:
        tree = ast.parse(data.decode("utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and node.args):
                continue
            arg = node.args[0]
            if not (isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes))):
                continue

            func = node.func
            is_b64decode = (
                (isinstance(func, ast.Attribute) and func.attr == "b64decode") or
                (isinstance(func, ast.Name) and func.id == "b64decode")
            )
            if is_b64decode:
                if isinstance(arg.value, str):
                    enc_b64 = arg.value
                elif isinstance(arg.value, bytes):
                    enc_b64 = base64.b64encode(arg.value).decode()
                else:
                    continue
                try:
                    compressed = _decrypt_stub_legacy(enc_b64)
                    inner = zlib.decompress(compressed).decode()
                    m_blob = re.search(r"_exec\('([A-Za-z0-9+/=]+)'\)", inner)
                    if m_blob:
                        return m_blob.group(1)
                except Exception:
                    pass

            is_decompress = (
                (isinstance(func, ast.Attribute) and func.attr == "decompress") or
                (isinstance(func, ast.Name) and func.id == "decompress")
            )
            if is_decompress:
                try:
                    inner = zlib.decompress(arg.value).decode()
                    m_blob = re.search(r"_exec\('([A-Za-z0-9+/=]+)'\)", inner)
                    if m_blob:
                        return m_blob.group(1)
                except Exception:
                    pass
    except Exception:
        pass

    # Oldest format: plain stub with _exec('...')
    m_old = re.search(rb"_exec\('([A-Za-z0-9+/=]+)'\)", data)
    if m_old:
        return m_old.group(1).decode()

    return None


def _get_file_magic(path: Path) -> str | None:
    """Return the magic string of an encrypted file, or None if not encrypted."""
    try:
        data = path.read_bytes()[:80]
        for magic in (MAGIC, OLD_MAGIC_07, OLD_MAGIC_06, OLD_MAGIC):
            if data.startswith(f"# {magic}".encode()):
                return magic
    except Exception:
        pass
    return None


def is_stub(path: Path) -> bool:
    return _get_file_magic(path) is not None


def encrypt_file(path: Path, password: str, secret: bytes) -> None:
    if is_stub(path):
        print(f"  [skip] already encrypted: {path}")
        return
    source   = path.read_bytes()
    content  = _build_encrypted_content(password, secret, source)
    path.write_text(content, encoding="utf-8")
    print(f"  [enc] {path}")


def store_encrypted_file(path: Path, password: str, secret: bytes, out_dir: Path, base: Path) -> None:
    """Encrypt a file and write the encrypted copy to out_dir, preserving structure.
    Original file is NOT modified."""
    if is_stub(path):
        print(f"  [skip] already encrypted: {path}")
        return
    source   = path.read_bytes()
    content  = _build_encrypted_content(password, secret, source)
    # Preserve relative path structure in output dir
    rel = path.relative_to(base)
    out_path = out_dir / rel
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    print(f"  [store] {path} → {out_path}")


def decrypt_file(path: Path, password: str, secret: bytes) -> None:
    if not is_stub(path):
        print(f"  [skip] not encrypted: {path}")
        return
    magic = _get_file_magic(path)
    blob = _extract_blob_from_stub(path)
    if not blob:
        print(f"  [ERR] cannot parse stub: {path}")
        return
    try:
        if magic == MAGIC:
            # PYCRPT08: dual-key, use decrypt path (password + license)
            plaintext = _decrypt_blob_v08(password, secret, blob)
        elif magic == OLD_MAGIC_07:
            # PYCRPT07 (legacy): dual-key, same blob layout
            plaintext = _decrypt_blob_v08(password, secret, blob)
        elif magic == OLD_MAGIC_06:
            # PYCRPT06: single-key, password + license
            plaintext = _decrypt_blob_v06(password, secret, blob)
        else:
            # PYCRPT05 and older: same blob format as PYCRPT06
            plaintext = _decrypt_blob_v06(password, secret, blob)
    except ValueError as e:
        print(f"  [ERR] {path}: {e}")
        return
    path.write_bytes(plaintext)
    print(f"  [dec] {path}")


# ── Helpers ───────────────────────────────────────────────────────────────────

def collect_files(target: Path, extensions: list) -> list:
    if target.is_file():
        return [target]
    files = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS]
        for fn in filenames:
            if any(fn.endswith(ext) for ext in extensions):
                files.append(Path(root) / fn)
    return files


def collect_all_files(target: Path) -> tuple[list, list]:
    """Collect all files in target. Returns (encryptable_files, copy_only_files).
    encryptable_files: .py files that will be encrypted
    copy_only_files: all other files that will be copied as-is"""
    if target.is_file():
        if target.suffix == ".py":
            return [target], []
        return [], [target]

    encryptable = []
    copy_only = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS]
        for fn in filenames:
            fpath = Path(root) / fn
            if fn.endswith(".py"):
                encryptable.append(fpath)
            else:
                copy_only.append(fpath)
    return encryptable, copy_only


def get_license_dir(target: Path) -> Path:
    """Return the directory where .license should live for this target."""
    if target.is_file():
        return target.parent
    return target


def prompt_new_password() -> str:
    # Allow automation via CRYPT_PASSWORD env var
    env_pw = os.environ.get("CRYPT_PASSWORD")
    if env_pw is not None:
        if len(env_pw) < 6:
            print("Password must be at least 6 characters."); sys.exit(1)
        return env_pw
    while True:
        pw  = getpass.getpass("Set encryption password: ")
        pw2 = getpass.getpass("Confirm password:        ")
        if pw != pw2:
            print("Passwords do not match. Try again.")
        elif len(pw) < 6:
            print("Password must be at least 6 characters.")
        else:
            return pw


# ── CLI ───────────────────────────────────────────────────────────────────────

def cmd_genkey(args):
    """Generate a .license file for the current machine."""
    target = args.target.resolve() if args.target else Path.cwd()
    if target.is_file():
        target = target.parent
    target.mkdir(parents=True, exist_ok=True)
    lic = target / ".license"
    if lic.exists():
        if input(f"License already exists at {lic}. Overwrite? [y/N] ").strip().lower() != "y":
            print("Aborted.")
            return
    generate_license(lic)
    print(f"License generated: {lic}")
    print(f"  Machine ID: {machine_id().hex()[:16]}...")
    print(f"  This license is bound to THIS machine only.")
    print(f"  Copy it to your project root before encrypting.")


def cmd_genenv(args):
    """Generate or merge CRYPT_LICENSE into a .env file (password NOT stored)."""
    target = args.target.resolve() if args.target else Path.cwd()
    if target.is_file():
        target = target.parent
    target.mkdir(parents=True, exist_ok=True)
    envf = target / ".env"

    was_existing = envf.exists()
    generate_env(envf)
    if was_existing:
        print(f"\nUpdated CRYPT_LICENSE in existing .env: {envf}")
        print(f"  (Any legacy CRYPT_PASSWORD line was removed for security.)")
    else:
        print(f"\n.env generated: {envf}")
    print(f"  Machine ID: {machine_id().hex()[:16]}...")
    print(f"  Contains: CRYPT_LICENSE only (machine-bound).")
    print(f"  The password is NOT stored in .env — it is needed only for")
    print(f"  encryption and decryption (restoring source).")
    print(f"  Encrypted files run with: python yourfile.py (needs .env with license, NO password)")


def cmd_encrypt(args):
    target = args.target.resolve()
    if not target.exists():
        print(f"Error: path not found: {target}"); sys.exit(1)

    files = collect_files(target, args.ext)
    files = [f for f in files if f.resolve() != Path(__file__).resolve()]
    if not files:
        print("No matching files found."); sys.exit(0)

    # Try .env first, then fall back to .license
    base = get_license_dir(target)
    envf = find_env(base)
    if envf:
        try:
            secret = load_env(envf, check_machine=True)
            print(f"Using .env (license): {envf}")
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
        password = prompt_new_password()
    else:
        lic = find_license(base)
        if lic:
            try:
                secret = load_license_secret(lic, check_machine=True)
                print(f"Using existing license: {lic}")
            except ValueError as e:
                print(f"License error: {e}"); sys.exit(1)
            password = prompt_new_password()
        else:
            # Generate .env (preferred) — license only, no password stored
            envf = base / ".env"
            secret = generate_env(envf)
            password = prompt_new_password()
            print(f"Generated .env: {envf}")
            print(f"  Machine ID: {machine_id().hex()[:16]}...")
            print(f"  .env contains license only — password is prompted separately.")

    print(f"\nEncrypting {len(files)} file(s) in: {target}\n")
    errors = 0
    for f in files:
        try:
            encrypt_file(f, password, secret)
        except Exception as e:
            print(f"  [ERR] {f}: {e}"); errors += 1
    print(f"\nDone. {len(files)-errors} encrypted, {errors} failed.")
    print("\n  Encrypted files run with: python yourfile.py")
    print("  Needs .env (machine-bound license) — NO password prompt.")
    print("  Cannot be decrypted without the license on the correct machine.")
    print("  To restore source: python crypt.py decrypt /path (needs password + license)")


def cmd_decrypt(args):
    target = args.target.resolve()
    if not target.exists():
        print(f"Error: path not found: {target}"); sys.exit(1)

    files = collect_files(target, args.ext)
    files = [f for f in files if f.resolve() != Path(__file__).resolve()]
    if not files:
        print("No matching files found."); sys.exit(0)

    # Try .env first, then fall back to .license
    base = get_license_dir(target)
    envf = find_env(base)
    if envf:
        try:
            secret = load_env(envf, check_machine=True)
            print(f"Using .env (license): {envf}")
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
        env_pw = os.environ.get("CRYPT_PASSWORD")
        password = env_pw if env_pw is not None else getpass.getpass("Decryption password: ")
    else:
        lic = find_license(base)
        if not lic:
            print("Error: .env or .license not found. Cannot decrypt without it.")
            sys.exit(1)
        try:
            secret = load_license_secret(lic, check_machine=True)
            print(f"Using license: {lic}")
        except ValueError as e:
            print(f"License error: {e}"); sys.exit(1)
        env_pw = os.environ.get("CRYPT_PASSWORD")
        password = env_pw if env_pw is not None else getpass.getpass("Decryption password: ")

    print(f"\nDecrypting {len(files)} file(s) in: {target}\n")
    errors = 0
    for f in files:
        try:
            decrypt_file(f, password, secret)
        except Exception as e:
            print(f"  [ERR] {f}: {e}"); errors += 1
    print(f"\nDone. {len(files)-errors} decrypted, {errors} failed.")


def cmd_store(args):
    """Encrypt .py files and copy all other files into a separate output directory.
    Originals are kept intact."""
    target = args.target.resolve()
    if not target.exists():
        print(f"Error: path not found: {target}"); sys.exit(1)

    # Collect ALL files: .py for encryption, everything else copied as-is
    py_files, other_files = collect_all_files(target)
    py_files = [f for f in py_files if f.resolve() != Path(__file__).resolve()]
    if not py_files and not other_files:
        print("No matching files found."); sys.exit(0)

    # Try .env first, then fall back to .license
    base = target if target.is_dir() else target.parent
    envf = find_env(base)
    lic = None
    if envf:
        try:
            secret = load_env(envf, check_machine=True)
            print(f"Using .env (license): {envf}")
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
        password = prompt_new_password()
    else:
        lic = find_license(base)
        if lic:
            try:
                secret = load_license_secret(lic, check_machine=True)
                print(f"Using existing license: {lic}")
            except ValueError as e:
                print(f"License error: {e}"); sys.exit(1)
            password = prompt_new_password()
        else:
            envf = base / ".env"
            secret = generate_env(envf)
            password = prompt_new_password()
            print(f"Generated .env: {envf}")
            print(f"  Machine ID: {machine_id().hex()[:16]}...")

    # Output directory
    out_dir = args.out.resolve()
    if out_dir == base:
        print("Error: output directory must be different from source."); sys.exit(1)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Copy .env to output dir so encrypted files can run from there
    out_env = out_dir / ".env"
    if not out_env.exists() and envf:
        shutil.copy2(envf, out_env)
        print(f"Copied .env to: {out_env}")
    # Also copy .license if it exists (backward compat)
    if envf is None and lic:
        out_lic = out_dir / ".license"
        if not out_lic.exists():
            shutil.copy2(lic, out_lic)
            print(f"Copied .license to: {out_lic}")

    # Encrypt .py files
    print(f"\nEncrypting {len(py_files)} .py file(s) → {out_dir}\n")
    errors = 0
    for f in py_files:
        try:
            store_encrypted_file(f, password, secret, out_dir, base)
        except Exception as e:
            print(f"  [ERR] {f}: {e}"); errors += 1

    # Copy non-.py files as-is (preserving structure)
    copied = 0
    copy_errors = 0
    if other_files:
        print(f"\nCopying {len(other_files)} non-.py file(s) → {out_dir}\n")
        for f in other_files:
            try:
                rel = f.relative_to(base)
                out_path = out_dir / rel
                out_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, out_path)
                copied += 1
            except Exception as e:
                print(f"  [ERR] {f}: {e}"); copy_errors += 1

    total_enc = len(py_files) - errors
    total_copied = copied
    print(f"\nDone. {total_enc} encrypted, {errors} encrypt errors, {total_copied} copied, {copy_errors} copy errors.")
    print(f"\n  Original files in: {base}  (unchanged)")
    print(f"  Encrypted copies in: {out_dir}")
    print(f"\n  Run encrypted files:  python3 {out_dir}/yourfile.py")
    print(f"  (Needs .env with license to run — no password prompt. Machine-bound.)")


def cmd_grant(args):
    """Generate a time-limited access token for a single encrypted file.
    The token works on any device for 10 minutes (or --ttl seconds)."""
    target = args.target.resolve()
    if not target.exists():
        print(f"Error: file not found: {target}"); sys.exit(1)
    if not is_stub(target):
        print(f"Error: not an encrypted file: {target}"); sys.exit(1)

    # Load credentials from .env or .license (must be on the original machine)
    base = target.parent
    envf = find_env(base)
    if envf:
        try:
            secret = load_env(envf, check_machine=True)
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
        password = os.environ.get("CRYPT_PASSWORD") or getpass.getpass("Password: ")
    else:
        lic = find_license(base)
        if not lic:
            print("Error: .env or .license not found. Run on the machine that encrypted the file.")
            sys.exit(1)
        try:
            secret = load_license_secret(lic, check_machine=True)
        except ValueError as e:
            print(f"License error: {e}"); sys.exit(1)
        password = os.environ.get("CRYPT_PASSWORD") or getpass.getpass("Password: ")

    ttl = args.ttl if args.ttl else TOK_TTL
    token = generate_access_token(target, password, secret, ttl=ttl)
    expiry = int(time.time()) + ttl
    print(f"\nAccess token for: {target.name}")
    print(f"Valid for:        {ttl // 60} min {ttl % 60} sec")
    print(f"Expires at:       {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(expiry))}")
    print(f"\n--- TOKEN (copy this) ---")
    print(token)
    print(f"--- END TOKEN ---\n")
    print(f"On any device, run:")
    print(f"  python3 crypt.py dtok {target.name} --token '<TOKEN>'")
    print(f"  (file must be in the same directory or provide full path)")


def cmd_dtok(args):
    """Decrypt a single file using a time-limited access token.
    Works on any device — no .env or .license needed."""
    target = args.target.resolve()
    if not target.exists():
        print(f"Error: file not found: {target}"); sys.exit(1)
    if not is_stub(target):
        print(f"Error: not an encrypted file: {target}"); sys.exit(1)

    token = args.token
    try:
        password, secret = verify_access_token(token, target)
    except ValueError as e:
        print(f"Token error: {e}"); sys.exit(1)

    print(f"Token verified for: {target.name}")
    blob = _extract_blob_from_stub(target)
    if not blob:
        print(f"Error: cannot parse encrypted stub: {target}"); sys.exit(1)
    try:
        plaintext = _decrypt_blob(password, secret, blob)
    except ValueError as e:
        print(f"Decrypt error: {e}"); sys.exit(1)
    target.write_bytes(plaintext)
    print(f"  [dec] {target}")
    print(f"\nDone. Source restored for: {target.name}")


def main():
    parser = argparse.ArgumentParser(
        description="Encrypt Python files into runnable stubs with license key + password."
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_gen = sub.add_parser("genkey", help="Generate a .license file for this machine")
    p_gen.add_argument("target", type=Path, nargs="?", default=None,
                       help="Directory for .license (default: current dir)")

    p_genenv = sub.add_parser("genenv", help="Generate a .env file with password + license")
    p_genenv.add_argument("target", type=Path, nargs="?", default=None,
                          help="Directory for .env (default: current dir)")

    p_enc = sub.add_parser("encrypt", help="Encrypt files")
    p_enc.add_argument("target", type=Path, help="File or directory to process")
    p_enc.add_argument("--ext", nargs="+", default=[".py"], metavar="EXT",
                       help="File extensions to process (default: .py)")

    p_dec = sub.add_parser("decrypt", help="Decrypt files back to source")
    p_dec.add_argument("target", type=Path, help="File or directory to process")
    p_dec.add_argument("--ext", nargs="+", default=[".py"], metavar="EXT",
                       help="File extensions to process (default: .py)")

    p_store = sub.add_parser("store", help="Encrypt copies to a separate dir (keeps originals)")
    p_store.add_argument("target", type=Path, help="Source file or directory to read")
    p_store.add_argument("out", type=Path, help="Output directory for encrypted copies")
    p_store.add_argument("--ext", nargs="+", default=[".py"], metavar="EXT",
                         help="File extensions to process (default: .py)")

    p_grant = sub.add_parser("grant", help="Generate a time-limited access token for one file")
    p_grant.add_argument("target", type=Path, help="Encrypted .py file to generate token for")
    p_grant.add_argument("--ttl", type=int, default=None,
                         help=f"Token lifetime in seconds (default: {TOK_TTL} = 10 min)")

    p_dtok = sub.add_parser("dtok", help="Decrypt a single file using an access token")
    p_dtok.add_argument("target", type=Path, help="Encrypted .py file to decrypt")
    p_dtok.add_argument("--token", required=True, help="Access token (from 'grant' command)")

    args = parser.parse_args()

    if args.action == "genkey":
        cmd_genkey(args)
    elif args.action == "genenv":
        cmd_genenv(args)
    elif args.action == "encrypt":
        cmd_encrypt(args)
    elif args.action == "decrypt":
        cmd_decrypt(args)
    elif args.action == "store":
        cmd_store(args)
    elif args.action == "grant":
        cmd_grant(args)
    elif args.action == "dtok":
        cmd_dtok(args)


if __name__ == "__main__":
    main()
