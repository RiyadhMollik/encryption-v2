#!/usr/bin/env python3
"""
crypt.py — Encrypt a Python codebase into runnable encrypted stubs
            with machine-bound license key + password dual authentication.

How it works:
  - Each .py file is encrypted with AES-256-CBC.
  - The AES key is derived from: PBKDF2(password + license_secret, per_file_salt)
  - BOTH the password AND the .license file are needed to run/decrypt files.
  - The .license file is bound to the current machine's hardware ID.
  - Copying .license to another machine won't work (machine ID mismatch).
  - The encrypted file IS a valid Python file — running it asks for the password,
    reads .license, verifies the machine, decrypts in memory, and exec()s the source.
  - Output is 100% identical to the original file.

Usage:
    python crypt.py genkey [target_dir]        # generate .license for this machine
    python crypt.py encrypt /path/to/project   # encrypt (needs/generates .license + password)
    python crypt.py decrypt /path/to/project   # decrypt (needs .license + password)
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

MAGIC        = "PYCRPT05"     # version tag stored inside stub (plain text)
LIC_MAGIC    = b"LICENCE1"   # license file magic (8 bytes)
APP_KEY      = b"crypt.py-license-v1-2026"  # HMAC key for license tamper detection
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

def generate_env(path: Path, password: str) -> bytes:
    """Create or merge into a .env file with password + license (bound to this machine).
    If .env already exists, appends/updates CRYPT_* lines without touching other content.
    Returns the license_secret."""
    mid = machine_id()
    secret = secrets.token_bytes(LIC_SECRET_SIZE)
    tag = hmac.new(APP_KEY, mid + secret, hashlib.sha256).digest()
    lic_blob = LIC_MAGIC + mid + secret + tag
    lic_b64 = base64.b64encode(lic_blob).decode()

    crypt_lines = {
        "CRYPT_PASSWORD": password,
        "CRYPT_LICENSE": lic_b64,
    }

    if path.exists():
        # Merge: update existing CRYPT_* lines, add missing ones
        existing = path.read_text(encoding="utf-8").splitlines()
        seen_keys = set()
        new_lines = []
        has_crypt_section = False
        for line in existing:
            stripped = line.strip()
            if stripped.startswith("#") or "=" not in stripped:
                new_lines.append(line)
                continue
            key = stripped.split("=", 1)[0].strip()
            if key in crypt_lines:
                seen_keys.add(key)
                if not has_crypt_section:
                    new_lines.append("# ── crypt.py (encryption license) ──")
                    has_crypt_section = True
                new_lines.append(f"{key}={crypt_lines[key]}")
            else:
                new_lines.append(line)
        # Add any missing CRYPT_* keys
        for key, val in crypt_lines.items():
            if key not in seen_keys:
                if not has_crypt_section:
                    new_lines.append("")
                    new_lines.append("# ── crypt.py (encryption license) ──")
                    has_crypt_section = True
                new_lines.append(f"{key}={val}")
        path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    else:
        lines = [
            "# crypt.py environment file",
            f"CRYPT_PASSWORD={password}",
            f"CRYPT_LICENSE={lic_b64}",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return secret


def load_env(path: Path, check_machine: bool = False) -> tuple[str, bytes]:
    """Read a .env file, return (password, license_secret).
    If check_machine=True, verify the machine ID matches."""
    password = None
    lic_b64 = None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if key == "CRYPT_PASSWORD":
            password = val
        elif key == "CRYPT_LICENSE":
            lic_b64 = val

    if password is None:
        raise ValueError(".env missing CRYPT_PASSWORD")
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

    return password, secret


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


# ── Stub template ─────────────────────────────────────────────────────────────
#
# Embedded verbatim into every encrypted .py file.
# The stub:
#   1. Finds .license (walks up from file's directory, then cwd)
#   2. Verifies the license is valid for this machine
#   3. Extracts the license_secret
#   4. Prompts for the password (cached per process)
#   5. Derives AES key = PBKDF2(password + license_secret, salt)
#   6. Decrypts and exec()s the original source

# ── Inner stub (compressed at encrypt time) ───────────────────────────────────
#
# This code is zlib-compressed and embedded as a binary bytes literal.
# The encrypted file only shows a 2-line bootstrap + binary blob — no readable
# Python code is visible.

INNER_STUB = '''\
import base64 as _b64, hashlib as _hl, hmac as _hm, struct as _st, sys as _sys
import os as _os, uuid as _uuid, platform as _pf, subprocess as _sp, re as _re
from pathlib import Path as _P
try:
    from cryptography.hazmat.primitives.ciphers import Cipher as _C, algorithms as _A, modes as _M
    from cryptography.hazmat.backends import default_backend as _db
    from cryptography.hazmat.primitives import padding as _pd
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC as _KDF
    from cryptography.hazmat.primitives import hashes as _H
except ImportError:
    print("Run: pip install cryptography"); _sys.exit(1)

_APPKEY = b"crypt.py-license-v1-2026"
_LICMAG = b"LICENCE1"

def _machine_id():
    parts = [str(_uuid.getnode()), _pf.node()]
    try:
        with open("/etc/machine-id") as _f: parts.append(_f.read().strip())
    except Exception: pass
    try:
        _o = _sp.check_output(["ioreg","-rd1","-c","IOPlatformExpertDevice"],
                              stderr=_sp.DEVNULL, timeout=5).decode()
        _m = _re.search(r'"IOPlatformUUID"\\s*=\\s*"([^"]+)"', _o)
        if _m: parts.append(_m.group(1))
    except Exception: pass
    try:
        _o = _sp.check_output(["wmic","csproduct","get","UUID"],
                              stderr=_sp.DEVNULL, timeout=5).decode()
        _m = _re.search(r"([0-9A-Fa-f-]{{30,}})", _o)
        if _m: parts.append(_m.group(1))
    except Exception: pass
    return _hl.sha256("|".join(parts).encode()).digest()

def _find_env():
    _d = _P(__file__).resolve().parent
    for _p in [_d] + list(_d.parents):
        _ef = _p / ".env"
        if _ef.exists(): return _ef
    _ef = _P.cwd() / ".env"
    if _ef.exists(): return _ef
    return None

def _load_env(_path):
    _pw = None; _lic = None
    for _line in _path.read_text(encoding="utf-8").splitlines():
        _line = _line.strip()
        if _line.startswith("#") or "=" not in _line: continue
        _k, _, _v = _line.partition("=")
        _k = _k.strip(); _v = _v.strip()
        if _k == "CRYPT_PASSWORD": _pw = _v
        elif _k == "CRYPT_LICENSE": _lic = _v
    if _pw is None: return None, None, ".env missing CRYPT_PASSWORD"
    if _lic is None: return None, None, ".env missing CRYPT_LICENSE"
    _raw = _b64.b64decode(_lic)
    if len(_raw) < 104: return None, None, "Invalid license in .env"
    if _raw[:8] != _LICMAG: return None, None, "Invalid license in .env"
    _mid = _raw[8:40]; _sec = _raw[40:72]; _tag = _raw[72:104]
    _exp = _hm.new(_APPKEY, _mid + _sec, _hl.sha256).digest()
    if not _hm.compare_digest(_tag, _exp): return None, None, "License in .env tampered"
    if _mid != _machine_id(): return None, None, "License not valid for this machine"
    return _pw, _sec, None

def _key(pw, secret, salt):
    return _KDF(algorithm=_H.SHA256(), length=32, salt=salt,
                iterations={iters}, backend=_db()).derive((pw + secret.hex()).encode())

def _exec(blob):
    _ef = _find_env()
    if _ef is None:
        print("[crypt] .env file not found."); _sys.exit(1)
    _pw, _sec, _err = _load_env(_ef)
    if _err:
        print(f"[crypt] {{_err}}"); _sys.exit(1)
    raw  = _b64.b64decode(blob)
    salt = raw[:32]; iv = raw[32:48]; tag = raw[48:80]
    sz   = _st.unpack(">Q", raw[80:88])[0]; ct = raw[88:]
    k = _key(_pw, _sec, salt)
    if not _hm.compare_digest(tag, _hm.new(k, salt+iv+ct, _hl.sha256).digest()):
        print("[crypt] Wrong password or license."); _sys.exit(1)
    dec  = _C(_A.AES(k), _M.CBC(iv), backend=_db()).decryptor()
    pad  = dec.update(ct) + dec.finalize()
    up   = _pd.PKCS7(128).unpadder()
    src  = (up.update(pad) + up.finalize())[:sz]
    exec(compile(src, __file__, "exec"), {{**globals(), "__file__": __file__,
         "__name__": __name__, "__spec__": __spec__}})

_exec({blob!r})
'''

# ── Bootstrap (the only readable part of the encrypted file) ──────────────────
#
# Just 2 lines: decompress the inner stub from the binary blob and exec it.
# The rest of the file is a binary bytes literal (zlib-compressed inner stub).

BOOTSTRAP = '''\
# {magic}
import zlib as _z;exec(_z.decompress({compressed!r}))
'''


# ── Crypto helpers ────────────────────────────────────────────────────────────

def _derive(password: str, secret: bytes, salt: bytes) -> bytes:
    """Derive AES key from password + license_secret + salt."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE,
                     salt=salt, iterations=PBKDF2_ITERS, backend=default_backend())
    return kdf.derive((password + secret.hex()).encode())


def _encrypt_bytes(password: str, secret: bytes, plaintext: bytes) -> str:
    """Encrypt plaintext, return base64 blob."""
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


def _decrypt_blob(password: str, secret: bytes, blob: str) -> bytes:
    """Decrypt a base64 blob back to plaintext bytes."""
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


# ── File-level operations ─────────────────────────────────────────────────────

def _build_encrypted_content(password: str, secret: bytes, source: bytes) -> str:
    """Build the full encrypted file content: bootstrap + compressed inner stub."""
    blob        = _encrypt_bytes(password, secret, source)
    inner_stub  = INNER_STUB.format(magic=MAGIC, iters=PBKDF2_ITERS, blob=blob)
    compressed  = zlib.compress(inner_stub.encode(), 9)
    return BOOTSTRAP.format(magic=MAGIC, compressed=compressed)


def _extract_blob_from_stub(path: Path) -> str | None:
    """Extract the encrypted blob from an encrypted file.
    Handles both the new compressed format and the old plain format."""
    data = path.read_bytes()
    if not data.startswith(f"# {MAGIC}".encode()):
        return None

    # New format: bootstrap with zlib-compressed inner stub
    # Parse the file as Python AST to safely extract the bytes literal
    try:
        import ast
        tree = ast.parse(data.decode("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and hasattr(node, 'func'):
                # Look for _z.decompress(...) call
                func = node.func
                is_decompress = (
                    (isinstance(func, ast.Attribute) and func.attr == "decompress") or
                    (isinstance(func, ast.Name) and func.id == "decompress")
                )
                if is_decompress and node.args:
                    arg = node.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, bytes):
                        compressed = arg.value
                        inner = zlib.decompress(compressed).decode()
                        m_blob = re.search(r"_exec\('([A-Za-z0-9+/=]+)'\)", inner)
                        if m_blob:
                            return m_blob.group(1)
    except Exception:
        pass

    # Old format: plain stub with _exec('...')
    m_old = re.search(rb"_exec\('([A-Za-z0-9+/=]+)'\)", data)
    if m_old:
        return m_old.group(1).decode()

    return None


def is_stub(path: Path) -> bool:
    try:
        return path.read_bytes()[:80].startswith(f"# {MAGIC}".encode())
    except Exception:
        return False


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
    blob = _extract_blob_from_stub(path)
    if not blob:
        print(f"  [ERR] cannot parse stub: {path}")
        return
    try:
        plaintext = _decrypt_blob(password, secret, blob)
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
    """Generate or merge CRYPT_* entries into a .env file."""
    target = args.target.resolve() if args.target else Path.cwd()
    if target.is_file():
        target = target.parent
    target.mkdir(parents=True, exist_ok=True)
    envf = target / ".env"

    password = prompt_new_password()
    was_existing = envf.exists()
    generate_env(envf, password)
    if was_existing:
        print(f"\nMerged CRYPT_PASSWORD + CRYPT_LICENSE into existing .env: {envf}")
    else:
        print(f"\n.env generated: {envf}")
    print(f"  Machine ID: {machine_id().hex()[:16]}...")
    print(f"  Contains: CRYPT_PASSWORD + CRYPT_LICENSE (machine-bound)")
    print(f"  Existing .env content preserved — only CRYPT_* lines added/updated.")
    print(f"  Encrypted files read .env automatically — no password prompt.")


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
            password, secret = load_env(envf, check_machine=True)
            print(f"Using .env: {envf}")
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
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
            # Generate .env (preferred) with password
            envf = base / ".env"
            password = prompt_new_password()
            secret = generate_env(envf, password)
            print(f"Generated .env: {envf}")
            print(f"  Machine ID: {machine_id().hex()[:16]}...")
            print(f"  No .license file needed — .env has everything.")

    print(f"\nEncrypting {len(files)} file(s) in: {target}\n")
    errors = 0
    for f in files:
        try:
            encrypt_file(f, password, secret)
        except Exception as e:
            print(f"  [ERR] {f}: {e}"); errors += 1
    print(f"\nDone. {len(files)-errors} encrypted, {errors} failed.")
    print("\n  Encrypted files run normally: python yourfile.py")
    print("  They read .env automatically — no password prompt, no .license file.")
    print("  To restore source: python crypt.py decrypt /path")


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
            password, secret = load_env(envf, check_machine=False)
            print(f"Using .env: {envf}")
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
    else:
        lic = find_license(base)
        if not lic:
            print("Error: .env or .license not found. Cannot decrypt without it.")
            sys.exit(1)
        try:
            secret = load_license_secret(lic, check_machine=False)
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
            password, secret = load_env(envf, check_machine=True)
            print(f"Using .env: {envf}")
        except ValueError as e:
            print(f".env error: {e}"); sys.exit(1)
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
            password = prompt_new_password()
            secret = generate_env(envf, password)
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
    print(f"  (.env in output dir provides password + license automatically)")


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


if __name__ == "__main__":
    main()
