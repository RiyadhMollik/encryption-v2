# ============================================================
#  crypt.py — Makefile
# ============================================================
#
#  Set your config below, then run:
#
#    make genenv     # generate .env (machine-bound license only — no password stored)
#    make encrypt    # encrypt all .py files in PROJECT_DIR (in-place, prompts for password)
#    make decrypt    # decrypt all .py files back to source (needs password + license)
#    make store      # encrypt .py + copy all other files to ENCRYPTED_DIR
#    make run        # run an encrypted file (NO password needed — runs anywhere)
#    make verify     # compare original vs encrypted file counts
#    make clean      # remove .env, .license, encrypted_output/
#    make help       # show this help
#
# ============================================================

# ── CONFIG: edit these paths ─────────────────────────────────
# Path to your Python project (directory or single file)
PROJECT_DIR    = /home/riyadh/Downloads/encryption/myproject

# Where to store encrypted copies (for `make store`)
ENCRYPTED_DIR  = /home/riyadh/Downloads/encryption/encrypted_output

# Password (set this OR use CRYPT_PASSWORD env var OR get prompted at encrypt/decrypt time)
# NOTE: The password is NEVER stored in .env. It is only needed for encrypt/decrypt,
#       NOT for running encrypted files (they run without any password or license).
CRYPT_PASSWORD = secret123

# File extensions to encrypt (in-place encrypt/decrypt)
EXTENSIONS     = .py

# Which encrypted file to run with `make run` (optional)
RUN_FILE       = $(ENCRYPTED_DIR)/app/main.py
# Which encrypted file to generate a token for (for `make grant`)
GRANT_FILE     = $(PROJECT_DIR)/01_two_sum.py

# Access token (for `make dtok` — paste token here or set TOKEN env var)
TOKEN          =
# ── END CONFIG ────────────────────────────────────────────────

# Internal — don't edit
PYTHON  = python3
CRYPT   = $(dir $(realpath $(lastword $(MAKEFILE_LIST))))crypt.py
ENV_VAR = CRYPT_PASSWORD=$(CRYPT_PASSWORD)

# ── Targets ───────────────────────────────────────────────────

.PHONY: genenv encrypt decrypt store run verify clean help grant dtok

help:
	@echo "============================================================"
	@echo "  crypt.py — Encryption Makefile"
	@echo "============================================================"
	@echo ""
	@echo "Commands:"
	@echo "  make genenv    — generate .env (machine-bound license only, no password stored)"
	@echo "  make encrypt   — encrypt .py files in PROJECT_DIR (in-place, prompts for password)"
	@echo "  make decrypt   — decrypt .py files back to source (needs password + license)"
	@echo "  make store     — encrypt .py + copy ALL other files to ENCRYPTED_DIR"
	@echo "  make run       — run an encrypted file (RUN_FILE)"
	@echo "  make verify    — compare original vs encrypted file counts"
	@echo "  make clean     — remove .env, .license, encrypted_output/"
	@echo "  make grant     — generate a 10-min access token for one file (GRANT_FILE)"
	@echo "  make dtok      — decrypt one file using an access token (GRANT_FILE + TOKEN)"
	@echo ""
	@echo "Config (edit at top of Makefile):"
	@echo "  PROJECT_DIR    = $(PROJECT_DIR)"
	@echo "  ENCRYPTED_DIR  = $(ENCRYPTED_DIR)"
	@echo "  CRYPT_PASSWORD = ***"
	@echo "  EXTENSIONS     = $(EXTENSIONS)"
	@echo "  RUN_FILE       = $(RUN_FILE)"

genenv:
	@echo "=== Generating .env (machine-bound license only — no password stored) ==="
	$(PYTHON) $(CRYPT) genenv $(PROJECT_DIR)
	@echo ""
	@echo "Done. .env contains license only."
	@echo "Password is needed only for encrypt/decrypt, NOT for running encrypted files."

encrypt:
	@echo "=== Encrypting: $(PROJECT_DIR) ==="
	$(ENV_VAR) $(PYTHON) $(CRYPT) encrypt $(PROJECT_DIR) --ext $(EXTENSIONS)
	@echo ""
	@echo "Done. Encrypted files run ANYWHERE with: python3 your_file.py"
	@echo "No password or license needed to run — just run it."

decrypt:
	@echo "=== Decrypting: $(PROJECT_DIR) ==="
	$(PYTHON) $(CRYPT) decrypt $(PROJECT_DIR) --ext $(EXTENSIONS)
	@echo ""
	@echo "Done. Source restored."

store:
	@echo "=== Storing encrypted copies: $(PROJECT_DIR) → $(ENCRYPTED_DIR) ==="
	@echo "    (.py files encrypted, all other files copied as-is)"
	$(ENV_VAR) $(PYTHON) $(CRYPT) store $(PROJECT_DIR) $(ENCRYPTED_DIR) --ext $(EXTENSIONS)
	@echo ""
	@echo "Done. Originals unchanged, encrypted copies in $(ENCRYPTED_DIR)."

run:
	@echo "=== Running: $(RUN_FILE) ==="
	$(PYTHON) $(RUN_FILE)

verify:
	@echo "=== Verifying: $(PROJECT_DIR) vs $(ENCRYPTED_DIR) ==="
	@echo ""
	@echo "Original total files:  $$(find $(PROJECT_DIR) -type f ! -path '*/.git/*' | wc -l)"
	@echo "Encrypted total files: $$(find $(ENCRYPTED_DIR) -type f ! -path '*/.git/*' | wc -l)"
	@echo ""
	@echo "Original .py files:  $$(find $(PROJECT_DIR) -name '*.py' | wc -l)"
	@echo "Encrypted .py files: $$(find $(ENCRYPTED_DIR) -name '*.py' | wc -l)"
	@echo ""
	@echo "Missing files (in original but not in encrypted):"
	@cd $(PROJECT_DIR) && find . -type f ! -path '*/.git/*' | sort > /tmp/_orig_files.txt; \
	cd $(ENCRYPTED_DIR) && find . -type f ! -path '*/.git/*' | sort > /tmp/_enc_files.txt; \
	missing=$$(comm -23 /tmp/_orig_files.txt /tmp/_enc_files.txt | grep -v '.env.original_backup'); \
	if [ -z "$$missing" ]; then \
		echo "  NONE — all files present ✓"; \
	else \
		echo "$$missing" | head -20; \
		count=$$(echo "$$missing" | grep -c .); \
		echo "  ... $$count missing file(s) ✗"; \
	fi; \
	rm -f /tmp/_orig_files.txt /tmp/_enc_files.txt
	@echo ""
	@echo "Encrypted .py files have PYCRPT header:"
	@bad=0; \
	for f in $$(find $(ENCRYPTED_DIR) -name '*.py'); do \
		if ! head -1 "$$f" | grep -q "PYCRPT"; then \
			echo "  NOT encrypted: $$f"; \
			bad=$$((bad + 1)); \
		fi; \
	done; \
	if [ "$$bad" -eq 0 ]; then \
		echo "  All .py files encrypted ✓"; \
	else \
		echo "  $$bad .py file(s) NOT encrypted ✗"; \
	fi

clean:
	@echo "=== Cleaning up ==="
	rm -f .env .license
	rm -rf $(ENCRYPTED_DIR)
	@echo "Done. Removed .env, .license, $(ENCRYPTED_DIR)/"

grant:
	@echo "=== Generating access token for: $(GRANT_FILE) ==="
	$(ENV_VAR) $(PYTHON) $(CRYPT) grant $(GRANT_FILE)
	@echo ""
	@echo "Done. Copy the token above and use:"
	@echo "  make dtok GRANT_FILE=<file> TOKEN='<token>'"

dtok:
	@echo "=== Decrypting with token: $(GRANT_FILE) ==="
	$(PYTHON) $(CRYPT) dtok $(GRANT_FILE) --token '$(TOKEN)'
