# PHP MySQL Dashboard & Zero-Knowledge Security Suite

This is a central dashboard and security suite built with PHP, MySQL, Web Crypto API (AES-GCM-256), and Bootstrap. It features user registration, login, granular role & feature permission management, Multi-Factor Authentication (MFA), an End-to-End Encrypted Vault, Crypt Share, Secure Notes, a Web 2FA/TOTP Authenticator, and a k-Anonymity Breach Check / Security Audit.

## Features

- **Registration & Login:** Secure authentication with `PASSWORD_ARGON2ID` hashing (including automatic transparent migration from legacy bcrypt hashes) and rate-limiting against brute-force attacks.
- **Role & Feature Permission Management (`admin.php`):**
  - New users are assigned the `user` role and have access to the **Password Generator** by default.
  - Admins can individually enable or disable each module per user (`Passwort-Generator`, `Tresor`, `Crypt Share`, `Sichere Notizen`, `2FA Authenticator`, `Security Audit`) or promote users to `admin`.
- **Account MFA (Multi-Factor Authentication):** Users can optionally enable TOTP MFA for their account login using authenticator apps (Google Authenticator, Authy, 2FAS, Aegis). MFA secrets are encrypted at rest with AES-256-GCM (`APP_ENCRYPTION_KEY` / `MFA_ENCRYPTION_KEY`).
- **🔐 End-to-End Encrypted Vault (`vault.php`):**
  - Store **Passwords**, **Keyfiles / SSH Keys**, and **Certificates** encrypted client-side in the browser using **AES-GCM-256** (`PBKDF2-SHA256`, 100,000 iterations).
  - **Categories / Folders & Favorites:** Organize entries into folders (e.g., *Arbeit*, *Privat*, *Server*, *Finanzen*, or custom categories), mark favorites (`⭐`), and filter/search in real time.
  - **Password & Entry History:** Every edit automatically preserves the previous encrypted state in `vault_item_history` (up to 20 versions per item) with 1-click view, copy, and restore.
  - **Encrypted Import & Export:** Export full vaults as encrypted JSON backups (`AES-GCM-256`) or CSV, and import from encrypted backups, **Bitwarden JSON**, or **KeePass / Bitwarden / Keeper / Browser CSV**.
  - **1-Click Crypt Share Transfer:** Share any vault entry directly as a 24-hour encrypted one-time link (including QR code).
- **🔑 Password, Username & Email-Alias Generator (`password_generator.php`):**
  - Generate cryptographically secure random passwords with configurable character sets, exact special-character count, and exclusion of ambiguous characters (`0, O, 1, l, I`).
  - **Username & Plus-Addressing Email-Alias Generator:** Generate memorable random usernames (e.g., `silent-falcon-4821`) or unique email aliases (e.g., `name+shop-a8f3k2@domain.de`).
  - **Direct Vault Transfer:** Hand over generated credentials directly into a selected Vault via `sessionStorage` without exposing secrets in the URL.
- **🔗 Crypt Share (`crypt_share.php` & `share.php`):**
  - Share files (up to 10 MB) end-to-end encrypted in the browser with a 24-hour expiration.
  - **Optional PIN / Password Protection:** Protect shares with an additional server-verified access PIN for 2-channel transmission (e.g., link via email, PIN + one-time key via SMS/messenger).
  - **Configurable View Limits:** Choose between `1x` (Burn-after-reading), `3x`, `5x`, `10x`, `25x`, or unlimited downloads within 24 hours.
  - **QR Code Generation:** Automatically generates a local SVG QR code for every share link for fast smartphone handoff.
- **📝 Secure Notes & Recovery Codes (`secure_notes.php`):**
  - Store free-text **Markdown notes** and **2FA Recovery / Backup Codes** end-to-end encrypted in the browser (`AES-GCM-256`), complete with tag filtering, search, `.txt`/`.md` import/export, and 1-click code copying.
- **⏱️ 2FA / TOTP Web-Authenticator (`totp_authenticator.php`):**
  - Store `otpauth://` / Base32 TOTP secrets end-to-end encrypted in the browser and generate live 6- or 8-digit 2FA codes every 30/60 seconds (`SHA-1`, `SHA-256`, `SHA-512`) with a visual countdown and QR code export for smartphone sync.
- **🕵️ Password Check & Breach Audit (`security_audit.php`):**
  - **HaveIBeenPwned (HIBP) Check via k-Anonymity:** Checks individual passwords or an entire Vault against known data breaches by transmitting **only the first 5 hex characters** of the SHA-1 hash. Neither the plaintext password nor the full hash ever leaves the browser.
  - Detects **breached passwords**, **reused passwords**, and **low-entropy/weak passwords** across a vault.
- **👤 Profile Management (`profile.php`):** Manage personal information and profile pictures.
- **🌗 Dark/Light Mode & PWA Support:** Switchable Dark/Light theme (`theme.js`) and Progressive Web App support (`manifest.json`, `sw.js`, `pwa.js`, `offline.html`).
- **🛡️ Hardened Security:** Strict Content Security Policy (CSP), COOP/CORP/HSTS/Permissions-Policy headers, `no-store` cache headers, session idle (30 min) and absolute (8 h) timeouts, CSRF protection with token rotation, hardened `php.ini` with function whitelisting, registration controls (`ALLOW_REGISTRATION`, `REGISTRATION_INVITE_CODE`), and HTTPS enforcement (via `.htaccess`).

## Requirements

- PHP 8.2 or higher (with `pdo`, `openssl`, `curl`, and `mbstring` extensions)
- MySQL / MariaDB (or SQLite for unit tests)
- Composer (for dependency management)
- Apache (for `.htaccess` HTTPS redirection support) or equivalent server configuration
- Optional: Node.js (for JavaScript unit tests)

## Installation and Setup

When deploying this application to a server, follow these steps:

1. **Clone the repository or copy the files to your web server root.**
   Ensure the files are located in your web directory (e.g., `/var/www/html/` or similar).

2. **Install Dependencies via Composer:**
   Because third-party packages (like the MFA and QR Code libraries) are not included in the repository (ignored via `.gitignore`), you **must** run `composer install`.
   Navigate to the project directory on your server and run:
   ```bash
   composer install
   ```
   *Note: If you get a "Failed to open stream: No such file or directory" error for `vendor/autoload.php`, it means you skipped this step.*

3. **Configure the Environment:**
   Copy the provided example environment file and create your own `.env` file:
   ```bash
   cp .env.example .env
   ```
   Edit the `.env` file and enter your database connection details and security settings:
   ```env
   DB_HOST=127.0.0.1
   DB_NAME=your_database_name
   DB_USER=your_database_user
   DB_PASS=your_database_password

   # Optional: Application URL & Trusted Proxies
   # APP_URL=https://passwort.example.com
   # TRUSTED_PROXIES=127.0.0.1

   # Optional: Registration control & invite code
   # ALLOW_REGISTRATION=true
   # REGISTRATION_INVITE_CODE=

   # Encryption key for MFA secrets at rest (AES-256-GCM, e.g. openssl rand -hex 32)
   # APP_ENCRYPTION_KEY=
   ```

4. **Database Setup:**
   Run the migration script to initialize or update all database tables (`users`, `login_attempts`, `vaults`, `vault_items`, `vault_item_history`, `crypt_shares`, `secure_notes`, `totp_entries`). Ensure your database user has sufficient privileges (`CREATE TABLE`, `ALTER TABLE`).
   ```bash
   php migrate.php
   ```

5. **First Login / Admin Creation:**
   Run the following command in your terminal to create the initial admin user:
   ```bash
   php create_admin.php <username> <password>
   ```
   After creating the admin user, you can navigate to `login.php` in your browser to log in.

## Testing & CI

Run the full test suite (PHPUnit, PHP security/ini checks, and Node.js unit tests):

```bash
composer test
```

Additional standalone JS test suites:
```bash
node password_generator.test.js
node vault.test.js
```

The GitHub Actions workflow `.github/workflows/composer-audit.yml` automatically validates `composer.json` and runs `composer audit --locked`.

## Troubleshooting

- **`vendor/autoload.php` missing:** Run `composer install` in the project directory.
- **Database connection errors:** Verify that your `.env` file exists, is readable by the web server, and contains the correct credentials.
- **HTTPS Redirection issues:** Ensure your server supports `.htaccess` overrides (e.g., `AllowOverride All` in Apache configuration) and that the `mod_rewrite` module is enabled.


## Weitere Hinweise & Architektur

- **Zero-Knowledge-Architektur:** Alle Tresor-Einträge (`vault.php`), sicheren Notizen (`secure_notes.php`), 2FA-Token-Secrets und Crypt-Share-Nachrichten (`crypt_share.php`) werden ausschließlich clientseitig im Browser per Web Crypto API (AES-256-GCM) ver- und entschlüsselt. Der Server speichert nur Chiffretext.
- **Offline & PWA:** Service Worker (`sw.js`), Web-App-Manifest (`manifest.json`) und `offline.html` ermöglichen die Nutzung als installierbare Web-App.
- **Tests:** PHPUnit-Tests (`./vendor/bin/phpunit`) sowie JavaScript-Tests (`node password_generator.test.js`, `node pwa.test.js`).
