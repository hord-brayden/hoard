# Hoard

**A password vault that's encrypted on your device with post-quantum encryption and unlocked by your YubiKey.**

**Use it:** https://hoard-vault.pages.dev
**Guides:** [Hoard: The Family Guide](https://hoard-vault.pages.dev/help.html) ([PDF](https://hoard-vault.pages.dev/hoard-family-guide.pdf)) for everyone · [Hoard: Security Design](https://hoard-vault.pages.dev/security.html) ([PDF](https://hoard-vault.pages.dev/hoard-security-design.pdf)) for engineers and auditors

- **No server, no account.** The page is static, and its Content Security Policy (`connect-src 'none'`) stops it from sending anything over the network.
- **Unlocked by a physical key.** WebAuthn PRF (CTAP2 `hmac-secret`) on a YubiKey, or a passkey (Face ID / Touch ID). The key must be touched and its PIN entered, and it answers only this site.
- **Post-quantum.** Each vault has its own ML-KEM-768 + X25519 (X-Wing) age identity. Key wraps are symmetric (256-bit).
- **Break glass.** An optional printed Emergency Kit code (125-bit, scrypt) opens the vault if every key is lost.
- **One file.** Your vault is a `.hoard` file, safe to keep in any cloud drive. Saves are automatic; a linked file stays current in Chrome/Edge.
- **All cryptography is [age](https://age-encryption.org) via [typage](https://github.com/FiloSottile/typage).** Hoard implements no primitives.

## Develop

```bash
npm install
npm test          # unit tests (kit codes, hostile-file parsing, CSV, generator)
npm run e2e       # real Chrome + virtual FIDO2 authenticators with PRF, production CSP
npm run build     # dist/ + dist/SHA256SUMS
npm run guides    # re-render the two guide PDFs from public/help.html and public/security.html (Chrome)
```

## Verify a deployment

```bash
npm ci && npm run build
for f in app.js app.css index.html help.html security.html; do
  echo "$f $(curl -s https://hoard-vault.pages.dev/$f | shasum -a 256 | cut -c1-16) $(shasum -a 256 dist/$f | cut -c1-16)"
done
```

## Layout

| Path | What |
|---|---|
| `src/app.js` | UI and protocols (create, unlock, add/remove key with master-key rotation, Emergency Kit) |
| `src/crypto.js` | Composition of age operations: vault identity, key wraps, Emergency Kit code |
| `src/format.js` | Strict parsing of `.hoard` files and decrypted vault JSON |
| `src/util.js`, `src/totp.js` | Password generator and strength, CSV import/export, RFC 6238 |
| `public/` | Static files, `_headers` (CSP and other headers), the two guides (HTML + rendered PDF, Fira Sans under OFL in `public/fonts/`) |
| `test/` | Unit and end-to-end tests |

Status: internal review only; an independent audit is planned. See [SECURITY.md](SECURITY.md).
