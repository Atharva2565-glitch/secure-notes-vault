# Secure Notes Vault

Private notes with **real encryption in your browser** — AES-256-GCM via the WebCrypto API, keys derived from your master password with PBKDF2-SHA256 (250,000 rounds). Titles, bodies and tags are encrypted *before* storage; the password and key exist only in memory while unlocked and are wiped on lock. No accounts, no server, nothing readable ever touches `localStorage`.

![Unlocked vault showing two decrypted notes in the list and editor, with the "Saved — encrypted" toast](docs/screenshot.png)

**Live demo:** https://atharva2565-glitch.github.io/secure-notes-vault/

## Try it in 30 seconds

1. Open the demo → **Create Vault** with any password of 8+ characters (try the strength meter)
2. Add a note: title, body, tags, favorite → **Save encrypted**
3. Press **Lock now** → wrong passwords are rejected; your password unlocks and decrypts everything again

## Features

- **Real cryptography** — PBKDF2-SHA256 key derivation (random 16-byte salt per vault), AES-256-GCM encryption with a fresh random IV per note, and an encrypted verifier token so wrong passwords fail cleanly
- **Whole-note encryption** — title, body, tags and favorite flag are encrypted as one payload; only timestamps stay in plaintext for sorting
- **Encrypted backup export/import** — download the vault file (still needs your password) and import it on another device/browser
- **Change password** — re-derives the key with a new salt and re-encrypts every note atomically
- **Auto-lock** — lock after 1/3/5/15 minutes idle (configurable), or manually; reloads always start locked
- **Search & organize** — live search across decrypted content, favorites filter, tags, word/character counts
- Password strength meter, show/hide toggles, optional password hint, shake feedback on wrong password
- Danger-zone vault wipe with confirmation

## Security model (honest limits)

- The vault is exactly as strong as your password: PBKDF2 with 250k rounds slows brute-force attacks but cannot save a weak/guessable password. Use 12+ characters.
- **There is no recovery:** lose the master password and the notes are unrecoverable by design. Export a backup and keep it somewhere safe.
- While unlocked, decrypted notes exist in page memory (necessary to display/edit them) — hence auto-lock.
- Anyone with access to this unlocked browser tab can read the notes; lock the vault when stepping away.

## Run locally

```bash
git clone https://github.com/Atharva2565-glitch/secure-notes-vault.git
cd secure-notes-vault
python -m http.server 8000
# visit http://localhost:8000   (WebCrypto needs HTTPS or localhost)
```

## Project structure

```
index.html   # setup/unlock screens, notes app, settings + confirm modals
styles.css   # charcoal/gold vault theme
script.js    # WebCrypto PBKDF2 + AES-GCM, vault storage, notes CRUD, backup I/O, auto-lock
docs/        # screenshot used above
```

## Tech

HTML · CSS · Vanilla JavaScript · WebCrypto API — no dependencies.

## Author

**Atharva Suryawanshi** — BCA student & developer
Portfolio: https://atharva2565-glitch.github.io/code-with-atharva-portfolio/

## License

MIT — see [LICENSE](LICENSE).
