# SecureFin UAAM

Flask prototype of SecureFin's User Authentication & Authorisation Module: customer registration, email verification at sign-in and role-based portal access (Customer, Support_Staff, System_Admin).

Developed and tested on macOS with Spyder. Steps for Windows follow the macOS steps.

## Run from Spyder on macOS

1. Download this repository (Code, then Download ZIP) and unzip it into a new folder, or clone it. Keep the `templates` and `tests` folders beside `app.py`. The first run creates a new database.
2. Open Terminal. Type `cd ` (including the space), drag the project folder from Finder into Terminal and press Return. Run:

   ```bash
   python3 -m venv .venv
   ./.venv/bin/python -m pip install -r requirements.txt "spyder-kernels>=3.1,<3.2"
   cp -n .env.example .env
   ./.venv/bin/python -c "import secrets; print(secrets.token_hex(32))"
   open -e .env
   ```

3. Enable [2-Step Verification](https://myaccount.google.com/security) on the Gmail sender account. Create an [App Password](https://myaccount.google.com/apppasswords). In `.env`, paste the generated random hex value after `SECRET_KEY=`, the full sender Gmail address after `SMTP_USERNAME=` and the Google App Password after `SMTP_APP_PASSWORD=`. Save the file and keep it private (it is excluded by `.gitignore`). If a managed Google account disables App Passwords, use an eligible sender or an SMTP provider that supports implicit TLS with username and password.
4. In Spyder, go to Preferences, then Python interpreter, and select the `.venv/bin/python` inside the project folder. Press Command+Shift+G in the macOS file picker to paste its full path if needed. Apply the change and restart the IPython kernel. These steps assume Spyder 6.1 (check Spyder, About Spyder); other versions need a matching `spyder-kernels` release.
5. Open `app.py` in Spyder and click Run. Visit http://127.0.0.1:5000. If port 5000 is occupied, stop the other app or set `PORT=5001` in `.env` and restart.
6. Register with an email inbox you can access. Sign in with your SecureFin username and password. After the password check, the app emails a six-digit code to the registered address. Check the inbox and Spam, then enter the code in the browser within five minutes. Registering does not send a code.

The Gmail address in `.env` is only the sender. Users receive mail at the address on their SecureFin account. The browser shows only instructions and a form, never the code. SMTP failures stop the sign-in and record a generic audit event.

## Run on Windows

Use Command Prompt or PowerShell in the project folder (open the folder in File Explorer, click the address bar, type `cmd` and press Enter). Python 3 must be installed from python.org.

```bat
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python -c "import secrets; print(secrets.token_hex(32))"
notepad .env
```

Fill in `.env` exactly as in step 3 above (`SECRET_KEY`, `SMTP_USERNAME`, `SMTP_APP_PASSWORD`). Then start the app and open http://127.0.0.1:5000:

```bat
.venv\Scripts\python app.py
```

- **Spyder on Windows:** install the kernel package with `.venv\Scripts\python -m pip install "spyder-kernels>=3.1,<3.2"`, then in Preferences, Python interpreter, select `.venv\Scripts\python.exe` and restart the kernel.
- **Staff accounts:** `.venv\Scripts\python -m flask --app app create-staff System_Admin`
- **Tests:** `.venv\Scripts\python run_tests.py`
- **Files:** Windows does not use the owner-only file permission step (it is skipped automatically), so protect the project folder with normal Windows account permissions.

## Staff accounts

There are no seeded accounts. From the project Terminal, run the command below and answer the prompts. For a support account, replace `System_Admin` with `Support_Staff`.

```bash
./.venv/bin/python -m flask --app app create-staff System_Admin
```

Use a new username and a mailbox available to the staff member. A registered email is unique, so use a different address, or an eligible Gmail plus alias, for each extra local test account. The legacy demo usernames cannot sign in.

## Configuration reference

Settings are read from `.env` (copy `.env.example`). Never commit `.env`.

| Variable | Purpose | Default |
|---|---|---|
| `SECRET_KEY` | Signs forms and keys the code hash. Required, 32 or more characters. | none |
| `SMTP_USERNAME`, `SMTP_APP_PASSWORD` | Sender Gmail address and its App Password | none |
| `SMTP_HOST`, `SMTP_PORT` | Mail server (implicit TLS) | `smtp.gmail.com`, `465` |
| `SECUREFIN_ENV` | `production` requires Secure cookies, adds HSTS and sends audit events to stdout | `local` |
| `SESSION_COOKIE_SECURE` | Set `true` when served over HTTPS | `false` |
| `PORT` | Local port | `5000` |
| `DATABASE_NAME`, `AUDIT_LOG_FILE` | Database and audit log file names | `securefin.db`, `audit.log` |

## Security and deployment

- **Sign-in:** after the username and password check, the server creates a five-minute challenge and emails a six-digit code to the account's registered address. SQLite keeps only a token-bound HMAC of the code, the number of guesses is capped, and the browser receives a pending token. On success the browser gets an opaque session token whose hash is stored in SQLite.
- **Sessions and access control:** logout revokes the session on the server. Role changes revoke the affected account's active sessions and pending challenges. Role and CSRF checks are enforced on the server.
- **Rate limits:** address-based limits use SQLite transactions and are shared across workers using the same database on one host. The separate account lockout and code-attempt limits remain. A multi-host deployment needs shared authoritative storage and trusted client-address handling at the ingress.
- **Key storage and TLS:** for staging, put the WSGI app behind HTTPS, keep the backend private, inject `SECRET_KEY` and the SMTP credentials through deployment secret management, and set `SECUREFIN_ENV=production` and `SESSION_COOKIE_SECURE=true`. Do not expose the Spyder development server. Configure the proxy to validate and control forwarded headers before using them for client-address accounting.
- **Files and logs:** on macOS and Linux the local database and log files use owner-only permissions. Production still needs encrypted volumes and backups, managed key storage and a protected log collector. Production mode also sends audit events to stdout so a supervisor can forward them. Local file permissions do not make logs immutable.
- **Limits:** email codes are a demonstration of email-based verification. Use a phishing-resistant authenticator such as WebAuthn for production sign-in. The demo has no password-reset flow.

## Validation

The 21 tests use a temporary database and mocked email delivery, so they run without Gmail. In Spyder, open `run_tests.py` and click Run, or from Terminal use `./.venv/bin/python run_tests.py`.

`ASVS_MAPPING.md` lists the OWASP ASVS requirements the prototype implements, where each is in the code and which test covers it. A live sign-in needs working sender credentials on your Mac, so the report includes screenshots of it. Use synthetic test accounts and redact email addresses, cookies and codes in screenshots.