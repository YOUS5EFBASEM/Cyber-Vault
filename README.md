# Cyber Vault

A small password vault for a company's staff. Each employee keeps their own passwords, an
administrator can share a company password with specific people, and everything is encrypted
before it ever leaves the desktop app. It is a desktop application (JavaFX) with its own server,
and both halves run on one machine: the server only listens on loopback and the app talks to it
over TLS.

![My Vault](docs/screenshots/my-vault.png)

## What it does

- **Personal vault.** Each account stores its own website logins, encrypted on the machine with a
  key derived from that account's password.
- **Company vault.** An administrator stores passwords the whole company shares, one entry per
  site, and gives access to named employees.
- **Permissions.** A separate screen lists who can read which shared site and takes access back.
- **Accounts.** The first account on a fresh vault becomes the administrator straight away. Later
  sign-ups wait for an administrator to activate or reject them, and accounts can be locked and
  unlocked.
- **Offboarding.** One action on an account takes back every shared password that person could open,
  closes the account so they cannot sign in again, and tells the administrator which passwords to
  change.
- **Audit log.** Sign-ins, account changes, sharing, revoking and deletions are written to a log
  an administrator can read inside the app.
- **Screen lock.** The current screen can be locked without signing out; the password opens it
  again.

## Screenshots

| | |
|---|---|
| ![Sign in](docs/screenshots/login.png) | ![Create account](docs/screenshots/register.png) |
| Sign in | Creating the first account |
| ![Company Vault](docs/screenshots/company-vault.png) | ![Accounts](docs/screenshots/accounts.png) |
| Company Vault | Accounts |
| ![Permissions](docs/screenshots/permissions.png) | ![Log](docs/screenshots/log.png) |
| Permissions | Log |
| ![Settings](docs/screenshots/settings.png) | ![Screen locked](docs/screenshots/locked.png) |
| Settings | Screen lock |

## Requirements

- JDK 21
- Maven 3.9 or newer
- A desktop session (Windows, macOS or Linux). JavaFX 21 is pulled in by Maven, so nothing extra has
  to be installed.

## Running it

It is two processes: the server first, then the app. Open two terminals in the project folder.

**Terminal 1, the server:**

```bash
mvn clean compile
mvn exec:java@server
```

Wait until it prints:

```
[Vault Server] Listening on 127.0.0.1:2027 (encrypted, TLS)
```

The first start also creates this computer's certificate, so that line is followed by a short note
about the certificate files it wrote.

**Terminal 2, the app:**

```bash
mvn javafx:run
```

The sign-in window opens. On a brand-new vault, choose **Create account**: the first account
becomes the administrator immediately. Every account created after that is an employee account and
needs an administrator to activate it before it can sign in.

The port can be changed with `-Dvault.port=2028` or the `VAULT_PORT` environment variable, and the
host with `-Dvault.host` / `VAULT_HOST`. Both sides have to agree on the port.

### Where the data lives

Everything the app writes goes under `~/.vaultsecurity`:

```
~/.vaultsecurity/
  server-data/
    users.txt            accounts: id, salt, password hash, role, full name, status
    user_keys.txt        each account's public key and its password-wrapped private key
    personal_vault.txt   personal entries, ciphertext only
    company_vault.txt    shared entries, ciphertext only
    company_keys.txt     the wrapped key for each shared entry
    permissions.txt      which employee may read which shared site
    audit_log.txt        the audit log
  tls/
    server-identity.p12  this computer's certificate and private key
    client-trust.p12     the truststore the app checks the server against
```

Deleting `~/.vaultsecurity` resets the vault completely. The certificate is created again on the
next start, and the next account created becomes the administrator.

## How it works

```
vault.client    JavaFX screens (FXML + one stylesheet), talks to the server through ApiClient
vault.server    VaultServer plus one ClientHandler thread per connection, text protocol over TLS
vault.security  AES-GCM, PBKDF2, RSA key wrapping, TLS contexts, certificate creation
vault.core      employee ids, network settings, reply framing
```

The app never touches the data files. It sends requests to the server over an encrypted socket, and
the server owns all storage. Entries are encrypted in the app before they are sent, so the server
holds ciphertext and never sees a stored password.

## Security notes

- **Transport.** The server binds to loopback only with an `SSLServerSocket`. On first start it
  creates a self-signed RSA-2048 certificate (SHA-256 with RSA, ten years). The app trusts that
  certificate through a pinned truststore and checks the server's host name on every connection.
  There is no plaintext path and no trust-all fallback: if the check fails, nothing is sent.
- **Sign-in.** Passwords are stored as PBKDF2-HMAC-SHA256 hashes with 600,000 iterations and a
  per-user random salt. Failed sign-ins are limited.
- **Vault entries.** Each entry is encrypted with AES-256-GCM, a fresh 12-byte IV every time, and a
  key derived from the account password with PBKDF2 at 210,000 iterations.
- **Sharing.** Each account has an RSA key pair. The private key is wrapped with the
  password-derived key and kept on the server in that wrapped form. A shared entry's key is wrapped
  once per recipient, so revoking access does not expose the others.
- **Offboarding.** Taking a person off the vault removes their sharing rows and the wrapped keys
  behind them in one step, closes the account, and writes one line in the log naming the passwords
  that were taken back.
- **Roles.** The server decides the role from its own account file at sign-in. Nothing the client
  sends can make a connection an administrator.
- **Local files.** The data folder and everything in it, the account files, the vault files, the
  audit log and the certificate material are kept to the account that runs the server: owner-only
  permissions on Linux and macOS, an owner-only access list on Windows.
- **The log.** It rotates instead of growing forever: once `audit_log.txt` passes 512 KB the old file
  becomes `audit_log.1.txt` and a fresh one starts.
- **Not covered.** The data folder is protected by the operating system account, the audit log is
  plain text, and the design is deliberately single machine.

## Tests

```bash
mvn test
```

132 tests covering the server, the encrypted transport, the crypto, the client protocol and the files the vault writes.

## Known limitations

- One machine only. The server binds to loopback by design, so it cannot be reached from another
  device.
- No installer yet; the app runs from Maven. The window icon set is already in
  `src/main/resources/vault/client/images/` for packaging.
- No password generator; passwords are typed or pasted.

## Putting it on GitHub

The repository is not under version control yet. From the project folder, on your own machine:

```bash
git init
git add .
git commit -m "Cyber Vault: personal and company password vault"
git branch -M main
git remote add origin https://github.com/<your-account>/<repo>.git
git push -u origin main
```

`target/`, `.idea/` and the runtime data folder are already ignored, so nothing generated or private
gets committed.

If you push this onto an existing repository, its earlier history comes with it. Files that were
committed there before, such as IDE settings, backup files or an old salt file, stay in that history
even though they are ignored now, and anyone opening the repository can still find them. A fresh
repository is the clean route. If an old `src/main/java/vault/core/Credential.java` is still in your copy, delete it
first: nothing uses it any more.

## License

MIT, see [LICENSE](LICENSE).
