# Hoard Backup (server)

An invite-only place to keep copies of encrypted `.hoard` files, so a lost laptop or a deleted file never means a
lost vault. **Not connected to the Hoard app yet**: the app still makes no network requests.

## What it can and can't see
- It stores the same encrypted file you would put in iCloud. It never sees a password, a key, a PIN or anything decrypted.
- It knows a nickname per member, when each copy was saved and its save number. Logs hold only the route, status and time.
- It cannot delete a saved copy, and neither can anyone else: every version is locked for 30 days (S3 Object Lock,
  compliance mode). The newest 30 older versions are kept after that.

## Who can use it
1. You create an invite with `node server/admin.mjs invite "Mom"`. There is no admin endpoint.
2. The invite works once, within 72 hours. Redeeming it creates a slot and a random secret that is kept **inside the
   encrypted vault**; the server stores only its SHA-256 hash.
3. Every save or download needs that secret. Wrong guesses are limited per network address.
4. Optionally the app registers a download-only ID derived from the Emergency Kit code, so the printed kit alone can
   fetch the newest copy (and the same kit already opens it).

Knowing the server's address, or reading this code, gives no way in.

## API
| Request | Needs | Does |
|---|---|---|
| `POST /join` `{invite}` | invite code | → `{slot, secret}` |
| `PUT /v/{slot}` | secret | stores a vault file (≤ 1 MB, must be a Hoard file, save number may not go backwards) |
| `GET /v/{slot}[?version=]` | secret | newest (or a given) copy |
| `GET /v/{slot}/versions` | secret | list of saved copies |
| `PUT /v/{slot}/recovery` `{id, token}` | secret | sets the Emergency Kit download ID (replaces the old one) |
| `GET /r/{id}` | kit token | newest copy |

Limits: 120 saves an hour per member, 10 join attempts and 30 wrong secrets an hour per address, 5 requests at once.

## Run it
```bash
node --test server/test/                         # no AWS needed
cd server/infra
terraform init -backend-config=backend.hcl       # backend.hcl and terraform.tfvars are not committed
terraform plan -out=hoard.tfplan && terraform apply hoard.tfplan
node ../admin.mjs invite "smoke test" 1
node ../smoke.mjs "$(terraform output -raw url)" <code>
```

Cost at family size is well under $1 a month; a $5 budget alert is included.
