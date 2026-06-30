# crypt.py — Python Source Code Encryption

Encrypt `.py` files into **runnable encrypted stubs**. Encrypted files run with
just the `.env` license file (no password prompt), but the original source code
can only be restored (decrypted) with both a password and the machine-bound license.

**No hardcoded keys** — the decryption key is derived from the machine-bound
license, not from anything in the file. AI or anyone with only the encrypted
file **cannot** decrypt it.

## Features

- **AES-256-CBC** encryption with HMAC-SHA256 integrity verification
- **No hardcoded keys** — the run key comes from the license_secret (machine-bound, in `.env`), NOT from the file
- **Dual-key design**: run with license (no password), decrypt requires password + license
- **Two-layer binary format**: decryption logic is zlib-compressed — the file looks like binary, not readable Python
- **Machine-bound license**: the license is tied to the machine that encrypted the files (hardware ID)
- **Password never stored**: `.env` contains only the license, never the password
- **Time-limited access tokens**: grant temporary cross-device decrypt access (10 min default)
- **Backward compatible**: can decrypt files from older formats (PYCRPT05, PYCRPT06, PYCRPT07)

## Requirements

```bash
pip install cryptography
```

## Quick Start

```bash
# 1. Generate .env (machine-bound license — no password stored)
python3 crypt.py genenv ./myproject

# 2. Encrypt all .py files (prompts for password)
python3 crypt.py encrypt ./myproject

# 3. Run an encrypted file (needs .env, NO password!)
python3 ./myproject/01_two_sum.py

# 4. Decrypt back to source (needs password + license)
python3 crypt.py decrypt ./myproject
```

---

## How It Works

### Security Model

| Action | Password needed? | License (.env) needed? |
|---|---|---|
| **Run** encrypted file (`python3 file.py`) | No | Yes |
| **Encrypt** (`crypt.py encrypt`) | Yes | Yes |
| **Decrypt** to source (`crypt.py decrypt`) | Yes | Yes |
| **Decrypt with token** (`crypt.py dtok`) | No (token has it) | No (token has it) |

- **Running** an encrypted file requires the `.env` file (machine-bound license).
  No password prompt — the license is read automatically. The `.env` must be
  present in the file's directory or a parent directory.
- **Decrypting** (restoring source code) requires both the password AND the
  machine-bound license. This protects your intellectual property.
- **AI cannot decrypt** the file from the file alone — the key comes from the
  license_secret in `.env`, not from any hardcoded value in the file.

### Why PYCRPT08 is secure (vs. PYCRPT07)

PYCRPT07 had a hardcoded key (`crypt.py-run-key-v1-2026`) embedded in every
encrypted file. This meant anyone (including AI) could extract the key from
the file and decrypt the source code without any external secret.

PYCRPT08 fixes this: the run key is derived from `SHA256(license_secret + salt)`,
where `license_secret` is only in `.env` (machine-bound, gitignored). The file
contains **no hardcoded keys** — the key material comes entirely from the
external license.

### Dual-Key Design (PYCRPT08)

The source code is encrypted with AES-256-CBC using a random **content key**.
That content key is stored **twice** in the file:

1. **Run part** — content key encrypted with `SHA256(license_secret + salt)`
   - Used when running the file (needs `.env` with license, no password)
   - The `license_secret` is machine-bound — NOT in the file
2. **Decrypt part** — content key encrypted with `PBKDF2(password + license_secret, salt)`
   - Used by the `decrypt` command (requires password + license)

### Two-Layer Binary Format

Encrypted files have only **3 lines** of readable code:

```python
# PYCRPT08
import zlib,zlib as _z
exec(compile(_z.decompress(b'x\xda\x95\x94k\x8f...binary data...'),__file__,"exec"))
```

| Layer | Description | Readable? |
|---|---|---|
| **Outer** (3 lines) | Tiny decoder: `zlib.decompress(blob)` → exec | Yes, but minimal |
| **Inner** (compressed binary) | Decryption logic (read .env, verify machine, derive key, decrypt, exec) | No — compressed binary |
| **Content** (inside blob) | Your actual Python source code | No — AES-256-CBC encrypted |

### Key Derivation

- **Run key**: `SHA256(license_secret + per_file_salt)` — needs `.env` (machine-bound)
- **Decrypt key**: `PBKDF2HMAC(SHA256, password + license_secret, salt, 480000 iterations)` — needs password + license
- **Content key**: random 32 bytes per file — encrypts the source code
- **Integrity**: HMAC-SHA256 tag over ciphertext (detects tampering/corruption)

### Machine Binding

The license is bound to the machine's hardware ID, computed from:
- MAC address (`uuid.getnode()`)
- Hostname (`platform.node()`)
- Linux: `/etc/machine-id`
- macOS: `IOPlatformUUID`
- Windows: machine UUID via `wmic`

Copying the license to another machine will fail the machine-ID check.

---

## CLI Commands

### `genenv` — Generate .env (license only)

```bash
python3 crypt.py genenv [target_dir]
```

Creates or updates a `.env` file with `CRYPT_LICENSE` (machine-bound).
The password is **never** stored in `.env`. If a legacy `CRYPT_PASSWORD` line
exists, it is removed for security.

### `encrypt` — Encrypt .py files

```bash
python3 crypt.py encrypt <target> [--ext .py .pyw]
```

Encrypts all `.py` files in the target directory (or a single file) in-place.
Requires `.env` (or `.license`) + password.

```bash
# Via prompt:
python3 crypt.py encrypt ./myproject

# Via env var (no prompt):
CRYPT_PASSWORD=mypassword python3 crypt.py encrypt ./myproject

# Custom extensions:
python3 crypt.py encrypt ./myproject --ext .py .pyw
```

### `decrypt` — Decrypt back to source

```bash
python3 crypt.py decrypt <target> [--ext .py .pyw]
```

Restores original source code. Requires `.env` (or `.license`) + password.

```bash
CRYPT_PASSWORD=mypassword python3 crypt.py decrypt ./myproject
```

### `store` — Encrypt copies to a separate directory

```bash
python3 crypt.py store <source_dir> <output_dir> [--ext .py]
```

Encrypts `.py` files and copies all other files to `output_dir`, preserving
directory structure. Originals are left unchanged. Copies `.env` to the output
directory so encrypted files can run from there.

```bash
CRYPT_PASSWORD=mypassword python3 crypt.py store ./myproject ./encrypted_output
```

### `run` — Run an encrypted file

```bash
python3 <encrypted_file.py>
```

No special command needed — just run the encrypted file directly with Python.
Needs `.env` (machine-bound license) in the file's directory or a parent.
No password required.

### `grant` — Generate a time-limited access token

```bash
python3 crypt.py grant <encrypted_file.py> [--ttl seconds]
```

Generates a time-limited, file-bound access token that allows decrypting a
single file on **any device** (bypasses machine-ID check). Default TTL: 600
seconds (10 minutes). Must be run on the machine that has the `.env`/`.license`.

```bash
CRYPT_PASSWORD=mypassword python3 crypt.py grant ./myproject/01_two_sum.py --ttl 3600
```

### `dtok` — Decrypt a file using an access token

```bash
python3 crypt.py dtok <encrypted_file.py> --token '<TOKEN>'
```

Decrypts a single file using a token from `grant`. Works on any device — no
`.env` or `.license` needed. The token must be for the same file name and
must not be expired.

```bash
python3 crypt.py dtok ./01_two_sum.py --token 'VE9LR1JBTlQ...'
```

### `genkey` — Generate a .license file (legacy)

```bash
python3 crypt.py genkey [target_dir]
```

Generates a standalone `.license` file (alternative to `.env`). Use this if
you prefer a separate license file instead of `.env`.

---

## Makefile

A `Makefile` is provided for convenience. Edit the config at the top:

```makefile
PROJECT_DIR    = /path/to/your/project
ENCRYPTED_DIR  = /path/to/output
CRYPT_PASSWORD = your_password
```

Then use:

```bash
make genenv     # generate .env (license only)
make encrypt    # encrypt all .py files (prompts for password or uses CRYPT_PASSWORD)
make decrypt    # decrypt all .py files back to source
make store      # encrypt + copy to ENCRYPTED_DIR
make run        # run an encrypted file (set RUN_FILE)
make verify     # compare original vs encrypted file counts
make grant      # generate a 10-min access token for one file
make dtok       # decrypt one file using an access token
make clean      # remove .env, .license, encrypted_output/
make help       # show all commands
```

---

## File Formats

### .env file

```bash
# crypt.py environment file (license only — password is prompted at runtime)
CRYPT_LICENSE=<base64 encoded license blob>
```

The license blob contains: magic (8 bytes) + machine_id (32 bytes) +
license_secret (32 bytes) + HMAC tag (32 bytes) = 104 bytes, base64-encoded.

### .license file (legacy alternative)

Binary file, same 104-byte layout as the license in `.env`.

### Encrypted .py file (PYCRPT08)

```
Line 1: # PYCRPT08
Line 2: import zlib,zlib as _z
Line 3: exec(compile(_z.decompress(b'<compressed inner bootstrap>'),__file__,"exec"))
```

The inner bootstrap (when decompressed) contains the decryption logic and the
base64-encoded blob:

```
Blob layout (base64, decoded):
  Run part (128 bytes):   salt(32) + iv(16) + tag(32) + ct(48)
    - content_key encrypted with SHA256(license_secret + salt)
    - license_secret is in .env (machine-bound) — NOT in the file
  Dec part (128 bytes):   salt(32) + iv(16) + tag(32) + ct(48)
    - content_key encrypted with PBKDF2(password + license_secret, salt)
  Content part:           iv(16) + tag(32) + sz(8) + ct(N)
    - source code encrypted with content_key (AES-256-CBC)
```

### Legacy formats

| Format | Description |
|---|---|
| `PYCRPT07` | Had hardcoded `APP_RUN_KEY` in file (insecure — AI can extract key). Still decryptable. |
| `PYCRPT06` | Single-layer, needs password+license to run. Still decryptable. |
| `PYCRPT05` | Two-layer with hardcoded stub key (insecure). Still decryptable. |

---

## Access Token Format

```
Token layout (base64, decoded):
  [0:8]      TOK_MAGIC (8 bytes)
  [8:16]     expiry timestamp (8 bytes, big-endian uint64)
  [16:48]    file_name_hash (32 bytes, SHA-256 of file name)
  [48:80]    license_secret (32 bytes)
  [80:82]    password_length (2 bytes, big-endian uint16)
  [82:82+N]  password (N bytes, UTF-8)
  [82+N:+32] HMAC-SHA256 tag (32 bytes)
```

Tokens are:
- **Time-limited** — expires after TTL (default 10 min)
- **File-bound** — only works for the file name it was generated for
- **Tamper-proof** — HMAC-signed
- **Cross-device** — bypasses machine-ID check

---

## Security Notes

- **No hardcoded keys** in the encrypted file — the run key is derived from the
  `license_secret` in `.env` (machine-bound), not from any value in the file.
- The password is **never stored** in `.env` or any file — only used at encrypt/decrypt time.
- The license is **machine-bound** — copying it to another machine fails the hardware ID check.
- The decryption algorithm is **public** (Kerckhoffs's principle) — security comes from the keys, not from hiding the code.
- The two-layer binary format provides **obscurity** (the decryption logic is compressed, not readable) but this is not a security boundary — the real security is AES-256-CBC + PBKDF2 + machine-bound license.
- PBKDF2 uses **480,000 iterations** to slow down brute-force attacks on the password.
- HMAC-SHA256 tags provide **integrity verification** — tampered files are detected and rejected.

### What this tool protects against

- Casual users reading your source code
- Source code being copied from encrypted files
- AI extracting the source from the file alone (no hardcoded key)
- Decryption on unauthorized machines (machine binding)

### What it does NOT protect against

- Someone with the `.env` license on the correct machine (they can run the file)
- Someone with both the password AND the license on the correct machine (they can decrypt)
- Side-channel attacks on the encryption

---

## Project Structure

```
encryption/
├── crypt.py          # The encryption tool
├── Makefile          # Convenience targets
├── README.md         # This file
├── .gitignore        # Ignores .env, .license, encrypted_output/
└── myproject/        # Sample project
    ├── .env          # License file (gitignored)
    ├── 01_two_sum.py
    ├── 02_binary_search.py
    ├── 03_knapsack.py
    ├── 04_bfs_shortest_path.py
    └── 05_lis.py
```

## License

This project is for personal/commercial use. See the source code for details.
