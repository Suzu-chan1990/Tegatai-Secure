<p align="center"><img src="./assets/banner-772x250.png" width="772" alt="Tegatai Secure"></p>

![WordPress](https://img.shields.io/badge/WordPress-7.2%2B-blue)
![PHP](https://img.shields.io/badge/PHP-8.4%2B-purple)
![License](https://img.shields.io/badge/license-GPLv2%2B-green)

# Tegatai Secure

Security plugin for WordPress. It combines a firewall, login protection, anti-spam, server rules, HTTP headers, path masking, scanners, session control, encrypted database backups and IP ban sharing between your own sites.

Rules that the web server can enforce are written to `tegatai-nginx.conf` (nginx) or `.htaccess` (Apache, LiteSpeed), so those requests are blocked before PHP starts. Everything else runs inside WordPress. Every module can be switched on and off on its own.

Current version: `2.3.4` – see [CHANGELOG.md](CHANGELOG.md).

---

## Screenshots

Taken on an empty demo site with sample data. All IP addresses are documentation ranges.

**Dashboard** – security score, recent events, blocked requests, active modules

![Dashboard](./screenshots/01-dashboard.webp)

**Firewall** – WAF switches, URL whitelist, custom regex rules, IP lists

![Firewall](./screenshots/02-firewall.webp)

**IP Prison** – active bans with source and expiry, release per IP

![IP Prison](./screenshots/11-ip-prison.webp)

**Login protection** – login limit, custom login slug, trusted devices, idle logout, 2FA with backup codes

![Login protection](./screenshots/03-login.webp)

**Server rules** – rules written to `tegatai-nginx.conf` / `.htaccess`

![Server rules](./screenshots/04-server-rules.webp)

**WP Masking** – neutral paths for plugins, themes and WordPress core

![WP Masking](./screenshots/05-wp-masking.webp)

**Scanner** – malware and integrity scan, file snapshot

![Scanner](./screenshots/06-scanner.webp)

**Secrets** – where each secret is loaded from, commands to create them

![Secrets](./screenshots/07-secrets.webp)

**The Hive** – node key, peer list, ban policy

![The Hive](./screenshots/08-hive.webp)

**API Guard** – token / HMAC protection for your own endpoints

![API Guard](./screenshots/09-api-guard.webp)

**Terminal** – live view of the traffic log

![Terminal](./screenshots/10-terminal.webp)

---

## Requirements

* WordPress 7.2 or newer
* PHP 8.4 or newer with OpenSSL and sodium; zlib for the GeoIP database
* nginx, Apache or LiteSpeed (Apache and LiteSpeed with mod_rewrite)
* WP-CLI to create the Hive and backup keys
* Optional post-quantum keys: 64-bit PHP (the code is bundled, no extension needed)

---

## Features

### Dashboard

* Security score with the reasons behind it and a list of recommended settings
* Recent security events and the most active blocked IPs of the last 24 hours
* Status widget on the WordPress dashboard

### Firewall

* WAF: checks URL, query string and request body for SQL injection, script injection, path traversal and PHP code patterns. Users who may edit posts are not checked.
* Own regex rules (one per line, with a check against slow patterns) and a URL whitelist
* IP whitelist and blacklist (one IP per line)
* Bad bot filter (attack tools and scripted clients) and optional blocks for AI crawlers and SEO crawlers. A separate switch lets AI assistants open a page when a person asks them to (Claude-User, ChatGPT-User, Perplexity-User) while training crawlers stay blocked. Real search engine bots are verified by reverse DNS and let through.
* Rate limit: 180 requests per minute, 60 for AJAX and API requests, then HTTP 429
* 404 trap: 20 not-found requests within 5 minutes ban the IP for 1 hour. Requests for typical scanner targets (`.env`, `phpmyadmin`, `shell.php` and others) ban it for 24 hours at once.
* Trap URL: a path listed as `Disallow` in `robots.txt`; a request for it bans the IP for 24 hours (part of the WAF)
* Upload guard: blocks uploads of executable files and scripts with a disguised extension
* Bans can be reported to AbuseIPDB (optional, see "External services")

### Login

* Login limit: 5 failed logins within 15 minutes lock the IP for 1 hour
* Custom login URL, blocking of `wp-login.php` and hiding of `/wp-admin/` for logged-out visitors
* Two-factor authentication for administrators: email code, authenticator app (TOTP) or both; one-time backup codes to download
* Email warning on a login from an unknown device
* Dashboard only for administrators and editors
* Logout of administrators after 60 minutes without activity
* Switch off application passwords
* Email alerts and webhook alerts (Discord, Slack) for security events

### Anti-spam

* Hidden honeypot field in the comment form and the login form
* Minimum fill time and referrer check for comments
* Maximum number of links per comment
* List of disposable email domains for comments and registration
* Cloudflare Turnstile or Google reCAPTCHA v2 / v3 (adjustable minimum score) for comments and login

### Threat intelligence

* Public block lists (opt-in, Firewall tab), downloaded twice a day and checked locally with a binary search; visitor IPs never leave the server
* Spamhaus DROP (IPv4 + IPv6) always blocks; blocklist.de attackers of the last 48 hours and Tor exit nodes: off, login / XML-RPC / comments only, or the whole site
* Fail open: a failed download keeps the previous list, a list older than 7 days blocks nothing; private networks, logged-in admins, whitelisted IPs and the Hive allowlist are never blocked
* `wp tegatai feeds-update`, `wp tegatai feeds-check <ip>`

### GeoIP

* Block or allow a list of countries, for the whole site or only for the login and XML-RPC
* Country lookup in a local database (DB-IP "IP to Country Lite"); visitor IPs are not sent anywhere
* Behind a trusted proxy (for example Cloudflare) the country header of the proxy is used
* Unknown countries and a missing database never block (fail open)

### Server rules (written to the nginx file or `.htaccess`)

* No directory listings
* Blocks sensitive files (`.env`, `.sql`, `.bak`, `.log`, `.git`), WordPress files such as `readme.html`, `license.txt` and `wp-config.php`, and dotfiles
* Blocks `xmlrpc.php`
* No PHP execution in the uploads folder
* No direct PHP requests in plugins and themes, with an exception list (preset for LiteSpeed Cache guest mode, Matomo and Burst Statistics) and a switch to allow them
* Bad bot filter on server level
* Hotlink protection for images, with a whitelist of allowed domains
* Own lists of protected folders and blocked files
* Detects the Bakkuappu backup plugin and denies its vault folder as well, when it lies inside the web root
* Works together with Bakkuappu 2.0.8+: pauses its own scheduled backups while Bakkuappu backs up reliably (and resumes by itself), asks Bakkuappu for a database snapshot on security incidents

### HTTP headers

X-Frame-Options, X-Content-Type-Options, X-XSS-Protection (sends `0`, outdated), HSTS (optionally with subdomains), Referrer-Policy, Permissions-Policy, a basic Content-Security-Policy, Cross-Origin-Opener-Policy (`same-origin-allow-popups`) and Cross-Origin-Resource-Policy (`same-site`).

The enabled headers are sent by PHP and written into the server rules (nginx file and `.htaccess` block), so they also reach responses without PHP: pages from a page cache (Kyasshu, WP Rocket, WP Super Cache, W3 Total Cache, LiteSpeed Cache …), static files and error pages. Each header is sent once: nginx drops PHP's copy with `fastcgi_hide_header`, Apache replaces it with `Header unset` + `Header always set`.

* nginx: a `location` with its own `add_header` does not inherit headers from the server block. Locations of other configurations (e.g. a cache plugin's nginx rules) need their own headers.
* If the hosting panel already sends HSTS, leave Tegatai's HSTS switch off.

### WP Masking

* Plugin and theme folders appear as `/assets/<name>/`; the names can be set per plugin and theme
* `/wp-includes/`, `/wp-json/` and `admin-ajax.php` get their own paths
* Removes `?ver=` parameters, script and style ids, the generator tag, RSD, wlwmanifest, shortlink and REST links, the emoji script, speculation rules and the `X-Pingback` header
* Optional neutral file names per file and a 404 for the original paths
* New paths are only used after a test request returned the real file

### Hardening

* Hides the WordPress version
* Switches off XML-RPC inside WordPress
* Switches off the theme and plugin file editor
* Blocks user enumeration through `?author=` for logged-out visitors
* Generic login error message instead of "wrong username" or "wrong password"
* Admin username trap: login attempts as `admin`, `administrator`, `root` or `webmaster` ban the IP for 24 hours, unless such an account exists
* Privilege guard: role changes to administrator by users who are not administrators are reverted
* Database cleanup on demand: expired transients, spam and trashed comments, post revisions, table optimization

### Scanners

* Main scanner: runs in the background in steps; compares the WordPress core files with the official checksums and plugin and theme files with a saved snapshot
* Malware scanner: searches PHP and JS files for typical backdoor and obfuscation patterns
* WordPress core check against the checksums of WordPress.org (read only; repairs go through "Re-install version" under Dashboard → Updates)
* Plugin check against the checksums of WordPress.org: modified, missing and extra files per plugin (read only; plugins not hosted on WordPress.org cannot be checked), also as `wp tegatai plugin-integrity`
* File integrity monitor for plugins, must-use plugins and themes
* Database scan for injected scripts in posts, post meta, comments, options and user meta
* Option scan for suspicious values in `wp_options`, with an exception list
* Cron scan for unknown or suspicious scheduled events, with an exception list
* Uploads monitor: finds scripts and executable files in the uploads folder
* Permission check for `wp-config.php`, `.htaccess` and `index.php`
* Quarantine: found files are moved out of reach (by hand or automatically) and can be downloaded or deleted
* Folder exclusions for the scans
* Daily check of WordPress, the installed plugins and themes against WPVulnerability (optional, off by default; only plugins and themes hosted on WordPress.org are sent, private ones never); findings with severity, CVE and fix version on the Scanner tab, `wp tegatai vuln-check`

### IP Prison

List of active bans with reason, source (this site or a Hive peer) and expiry; single IPs can be released.

### Sessions

* List of active sessions per user; end single sessions
* Session ends when the IP address or the browser changes (each optional)
* One session per user
* Maximum session length in minutes
* Successful logins are logged with user, role, IP and browser

### Backups

* Database backups by hand or daily / weekly by WP-Cron; the newest 7 are kept
* Always encrypted: with a public-key backup key (X25519, XChaCha20-Poly1305) or with a secret from the secrets file
* Optional post-quantum backup key: X-Wing (X25519 + ML-KEM-768) in a separate key file
* Without SSH: create the post-quantum key file in the admin as a download and upload it yourself
* Recovery sheet: the post-quantum key split into three shares (any two restore it), printable with QR codes
* Consistent snapshot of InnoDB tables, low memory use (streamed in 1 MB chunks)
* Download as a gzip SQL file that imports with `mysql` or phpMyAdmin

### Secrets

* Keys, API secrets, captcha secret keys and the webhook URL are read from a PHP file outside the web root or from `wp-config.php`, never from the database
* Status page with a ready shell command to create the file
* Sudo PIN (bcrypt hash) to show secrets in the admin

### Extras

* REST API only for logged-in users
* Disable right-click and text copying on the front end
* Export and import of all settings as a JSON file

### Logs

* Event log in its own database table (30 days, at most 5000 entries)
* Tamper-evident log: every entry is chained to the previous one (SHA-256); daily anchor by e-mail, webhook or to the Hive peers; check in the Logs tab or with `wp tegatai log-verify`
* Security timeline
* Terminal: live view of the traffic log in the browser

### API Guard (separate page)

Protects your own endpoints (match by "contains", exact path or regex) with a static token or an HMAC signature, timestamp check, one-time request IDs, an IPv4 / IPv6 allowlist, a rate limit and a delay after failed authentication.

### The Hive (separate page)

Shares IP bans between your own WordPress sites. Messages are signed with Ed25519 and encrypted (X25519); with the optional post-quantum key (v3) they are signed with Ed25519 and ML-DSA-65 and encrypted with X-Wing (X25519 + ML-KEM-768). Sites without a key can use HMAC-SHA256. A switch limits the Hive to post-quantum peers. Forward secrecy: every post-quantum node uses a new daily key for incoming messages and deletes it after two days. Network overview: every post-quantum node reports its versions, last backup, active bans, pending updates, warnings and its log anchors once an hour, shown as one table on the Hive page (the values of single columns can be hidden with Hide / Show). Per-peer rate limit, ban duration and a never-ban list; whitelisted, private and server IPs are never banned.

### WP-CLI

`wp tegatai hive-keygen [--pq]`, `wp tegatai hive-pubkey [--pq]`, `wp tegatai backup-keygen [--pq]`, `wp tegatai pq-selftest`, `wp tegatai plugin-integrity`, `wp tegatai backup-key-shares`, `wp tegatai backup-key-restore` and `wp tegatai log-verify`.

---

## Data storage

* Settings and the event log: WordPress database (own tables `tegatai_logs`, `tegatai_settings`, `tegatai_quarantine`)
* Backups, quarantine, logs, snapshots, GeoIP database, the nginx file and the daily Hive keys (deleted after two days): `wp-content/uploads/tegatai-secure/`, protected by `.htaccess`, `web.config` and nginx rules
* Secrets and keys: only in files that you create outside the web root, or in `wp-config.php`

---

## Installation

1. Install the ZIP of a [release](https://github.com/Suzu-chan1990/Tegatai-Secure/releases) under **Plugins → Add New → Upload Plugin**, or copy the plugin folder to `wp-content/plugins/tegatai-secure`.
2. Activate it under **Plugins**.
3. Open **Tegatai Secure** in the admin menu and switch on the modules you want.

### Server rules

**nginx:** Tegatai writes `tegatai-nginx.conf` into its own folder in the uploads directory (`wp-content/uploads/tegatai-secure/server/`). The exact path is shown under **Server**. Include it once in the `server` block and reload nginx:

```nginx
server {
    # ...
    include /path/to/wordpress/wp-content/uploads/tegatai-secure/server/tegatai-nginx.conf;
}
```

Updating from 2.2.1 or older: earlier versions wrote the file into the WordPress folder or to uploads/tegatai-server/. The file in uploads/tegatai-server/ is kept up to date as long as that folder exists, so an include that still points there keeps working. Change the include line to the new path (only once the file exists there), test with `nginx -t` and reload nginx. The Server tab checks over HTTP whether nginx uses the new file; then it offers a button that removes the old folder.

After changing server rules or WP Masking in Tegatai, reload nginx again.

**Apache / LiteSpeed:** the rules are written into WordPress' `.htaccess` (block `Tegatai-Secure`, placed in front of the WordPress block). Only mod_rewrite is needed, the same as for permalinks.

### Secrets file

Tegatai never stores secrets (keys, API secrets, captcha secret keys, webhook URLs) in the database. It reads them from a PHP file outside the web root, or from constants in `wp-config.php`. Tegatai only reads this file; you create it.

The path is set in `wp-config.php` (only the path, no secret). There is no default location, because only you know which folders lie outside the web root:

```php
define('TEGATAI_SECRETS_FILE', '/var/www/example.com/secrets/tegatai-secrets.php');
```

Without this line the file is not read (secrets defined directly as constants in `wp-config.php` still work). The Hive and backup key files are kept in the same folder.

Content:

```php
<?php
return [
    'TEGATAI_HIVE_SECRET'   => 'tg_hmac_...',
    'TEGATAI_API_SECRET'    => '...',
    'TEGATAI_SUDO_PIN'      => '$2y$10$...',
    'TEGATAI_BACKUP_SECRET' => '...',
    'TEGATAI_ABUSEIPDB_KEY' => '...',
    'TEGATAI_RECAPTCHA_SECRET' => '...',
    'TEGATAI_TURNSTILE_SECRET' => '...',
    'TEGATAI_ALERT_WEBHOOK'    => 'https://discord.com/api/webhooks/...',
];
```

* Only these names are read. A value that is also defined in `wp-config.php` wins.
* **Management → Secrets** shows a ready shell command that writes the complete file (folder `0700`, file `0600`) with all values Tegatai currently knows. Run it as the site's PHP-FPM user, not as root.
* Updating from 2.2.1 or older: secrets that older versions kept in the database (API sync secret, backup secret, Hive shared secret, captcha secret keys, webhook URL) are included in that command. As soon as they are in the file, Tegatai deletes the database copies. Until then they are only read, never written.
* The Secrets tab shows the commands to create each value.

Create values:

```bash
php -r "echo 'tg_hmac_' . bin2hex(random_bytes(32)), PHP_EOL;"           # TEGATAI_HIVE_SECRET
php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"                        # TEGATAI_API_SECRET / TEGATAI_BACKUP_SECRET
php -r "echo password_hash('YourPin', PASSWORD_BCRYPT), PHP_EOL;"        # TEGATAI_SUDO_PIN
```

#### Sudo PIN

`TEGATAI_SUDO_PIN` is a bcrypt hash. The PIN unlocks the display of secrets in the admin (and the generator for new keys). Only the hash is stored, never the PIN.

### Backup key

Backups are encrypted with a backup key (recommended) or with `TEGATAI_BACKUP_SECRET`. Tegatai never writes key files itself: `wp tegatai backup-keygen` prints the key file, and you redirect it into the file, **as the site's PHP-FPM user** (not as root). The Backups tab shows this command with the right paths:

```bash
mkdir -p /var/www/example.com/secrets && chmod 700 /var/www/example.com/secrets && (umask 077; wp tegatai backup-keygen --path=/var/www/example.com/htdocs > /var/www/example.com/secrets/tegatai-backup-key.php.new) && mv -n /var/www/example.com/secrets/tegatai-backup-key.php.new /var/www/example.com/secrets/tegatai-backup-key.php
```

* The key file lives next to `tegatai-secrets.php` (file `0600`, folder `0700`). `mv -n` never overwrites an existing key. Another location: `define('TEGATAI_BACKUP_KEY_FILE', '/path/tegatai-backup-key.php');`
* Every backup gets its own random key, which is sealed to the public key (X25519, `crypto_box_seal`). The data is encrypted in chunks with XChaCha20-Poly1305 (`crypto_secretstream`); changed, reordered or cut-off files are rejected.
* Tegatai never creates this key on its own. To replace a key, move the old file away first; older backups then need a copy of the old file.
* **Keep a copy of the key file outside the server.** Without it the backups cannot be decrypted.
* Optional: if the file only contains `public_key` (the `private_key` line removed and kept offline), the server can still write backups but cannot decrypt them. To download one decrypted, put the full file back for that time.

#### Post-quantum backup key (optional, since 2.3.0)

`wp tegatai backup-keygen --pq` prints a second, separate key file `tegatai-backup-pq-key.php` (the X25519 key file stays as it is). The Backups tab shows the command with the right paths:

```bash
mkdir -p /var/www/example.com/secrets && chmod 700 /var/www/example.com/secrets && (umask 077; wp tegatai backup-keygen --pq --path=/var/www/example.com/htdocs > /var/www/example.com/secrets/tegatai-backup-pq-key.php.new) && mv -n /var/www/example.com/secrets/tegatai-backup-pq-key.php.new /var/www/example.com/secrets/tegatai-backup-pq-key.php
```

* While this file is present, new backups use the format TGB5: X-Wing (X25519 + ML-KEM-768) gives a fresh shared key per backup, the data key is derived from it with HKDF-SHA256, the data itself is the same XChaCha20-Poly1305 stream.
* Older backups keep their format and their key; keep the old key files as long as you need those backups.
* The file holds a 32-byte seed (`xwing_seed`) and the public key. Without `xwing_seed` the server can still write backups but not decrypt them (seed kept offline). Other location: `define('TEGATAI_BACKUP_PQ_KEY_FILE', '/path/tegatai-backup-pq-key.php');`
* **Keep a copy of this key file outside the server as well.**

#### Without SSH and recovery sheet (since 2.3.2)

* **No SSH or WP-CLI:** "Create key file (download)" in the Backups tab creates a new key and offers `tegatai-backup-pq-key.php` as a download. Nothing is stored on the server; upload the file with SFTP or your host's file manager into the folder shown there.
* **Recovery sheet (2 of 3):** with the Sudo PIN, "Print recovery sheet" splits the seed into three shares (Shamir secret sharing over GF(256)) and opens a printable page with each share as text and QR code. Any two shares restore the key; one share alone reveals nothing. Each sheet is new (shares of different sheets cannot be combined); nothing is stored.
* **Restore:** "Restore key from two shares" (Backups tab) or `wp tegatai backup-key-restore <share1> <share2>` gives back the key file. Typing errors are caught by check digits.

Without a backup key, backups use the same XChaCha20-Poly1305 chunks with a key derived from `TEGATAI_BACKUP_SECRET` (secrets file). Without either, no backup is written. Older backups (AES-256-GCM from 1.5 to 2.1.0, AES-256-CBC before 1.5) can still be downloaded. AES-256-GCM files are decrypted in memory (PHP has no streaming GCM); for a very large one, the download says how much memory it needs. Decrypted downloads go through a temporary `0600` file in the backup folder, which is deleted right after.

### The Hive

#### Node keys

Tegatai never creates or writes keys on its own. Create the key once per site, **as the site's PHP-FPM user** (not as root). `wp tegatai hive-keygen` prints the key file; the command shown on the Hive page redirects it into the file:

```bash
mkdir -p /var/www/example.com/secrets && chmod 700 /var/www/example.com/secrets && (umask 077; wp tegatai hive-keygen --path=/var/www/example.com/htdocs > /var/www/example.com/secrets/tegatai-hive-key.php.new) && mv -n /var/www/example.com/secrets/tegatai-hive-key.php.new /var/www/example.com/secrets/tegatai-hive-key.php
```

* The key file lives next to `tegatai-secrets.php` (file `0600`, folder `0700`). `mv -n` never overwrites an existing key; to replace one, move it away first (all peers then need the new public key).
* Other location: `define('TEGATAI_HIVE_KEY_FILE', '/path/tegatai-hive-key.php');`, or the key itself as `TEGATAI_HIVE_PRIVATE_KEY` in `wp-config.php`. If two sites share one secrets folder, give each its own `TEGATAI_HIVE_KEY_FILE`.
* The line for the other sites is printed by the command, shown on the Hive page and printed by `wp tegatai hive-pubkey`.

#### Peer list

On every site, list all other sites, one per line:

```text
https://site-a.example | ed25519:<public key of site A>
https://site-b.example | ed25519:<public key of site B>
https://old-site.example | tg_hmac_pair-secret        (no key yet, HMAC)
```

Sites can be switched one by one. To remove a site from the network, delete its line on the others. When all sites use keys, `TEGATAI_HIVE_SECRET` can be removed and strict peer mode switched on.

#### Post-quantum keys (protocol v3, optional, since 2.3.0)

`wp tegatai hive-keygen --pq` prints a separate key file `tegatai-hive-pq-key.php` with three 32-byte seeds (Ed25519, ML-DSA-65, X-Wing); the Ed25519 key file stays for peers that are not switched yet. Other location: `define('TEGATAI_HIVE_PQ_KEY_FILE', '/path/tegatai-hive-pq-key.php');`

The Hive page and `wp tegatai hive-pubkey --pq` show the line for the other sites. It is long (about 4,300 characters) because it holds three public keys:

```text
https://site-a.example | pq:<public keys of site A>
```

* A peer with a `pq:` line is only accepted over v3, never over v2 or HMAC.
* Switch peers one by one: a site can only use the `pq:` line of another site that runs 2.3.0 or newer and has created its post-quantum key.
* "Post-quantum only" (Hive page) sends to and accepts from `pq:` peers only.

#### Forward secrecy (since 2.3.2)

Every post-quantum node creates a new X-Wing key per day (UTC) for incoming messages, sends its public half to the v3 peers (inside the signed message) and deletes the seed after two days. Peers encrypt to this daily key; a key stolen later cannot decrypt older recorded messages. The daily seeds are kept in a private file of the data folder (random name, PHP guard, `0600`). Without a daily key of a peer (not announced yet, older version) the long-term key is used. The column "FS" of the network overview shows where it is active.

### WP Masking

Activation:

1. Switch the options on and save the names.
2. nginx: reload nginx. Apache and LiteSpeed read the `.htaccess` at once.
3. Click **Check new paths**.

Tegatai requests every new path once and only uses paths that returned the real file, so a missing nginx reload does not break the site. New file names are found when pages are visited and checked every hour. On Apache and LiteSpeed the mapping is part of the Tegatai block in `.htaccess`.

### API Guard (HMAC)

```php
$method    = 'POST';
$uri       = '/api/sync';                  // exact REQUEST_URI incl. query string
$timestamp = time();
$req_id    = bin2hex(random_bytes(16));
$body      = json_encode(['example' => true]);   // raw request body ('' for GET)

$signature = hash_hmac(
    'sha256',
    $method . '|' . $uri . '|' . $timestamp . '|' . $req_id . '|' . hash('sha256', $body),
    'YOUR_SECRET'
);
// Headers: X-Tegatai-Timestamp, X-Tegatai-Req-Id, X-Tegatai-Signature
```

Each `req_id` is accepted once. Since 1.4.2 the signature includes the method and the body hash; clients using the older `uri|timestamp|req_id` format must be updated.

### WP-CLI

```bash
wp tegatai hive-keygen [--pq]        # print the Hive key file of this site (--pq: post-quantum key)
wp tegatai hive-pubkey [--pq]        # print the peer line of this site
wp tegatai backup-keygen [--pq]      # print the backup key file of this site (--pq: post-quantum key)
wp tegatai pq-selftest               # check the post-quantum code with this PHP
wp tegatai plugin-integrity          # check the plugins against the WordPress.org checksums
wp tegatai backup-key-shares         # print three recovery shares of the post-quantum backup key
wp tegatai backup-key-restore <s1> <s2>  # print the key file restored from two shares
wp tegatai log-verify                # verify the chain of the event log
```

Run them as the PHP-FPM user of the site.

---

## FAQ

### Do I have to change my web server configuration?

With Apache or LiteSpeed the rules are written into `.htaccess`. With nginx, include `tegatai-nginx.conf` once in the `server` block and reload nginx after changing server rules or WP Masking.

### Does the plugin send visitor data to other services?

GeoIP lookups are local. Other services are only contacted when the matching feature is switched on, see "External services".

### Where are the secrets stored?

In a PHP file outside the web root or in `wp-config.php`, never in the database, see "Installation → Secrets file". Tegatai only reads these files; keys for The Hive and for backups are printed by WP-CLI and written by you.

### Is the post-quantum code audited?

The post-quantum algorithms come from the bundled library [paragonie/pqcrypto_compat](https://github.com/paragonie/pqcrypto_compat) (ISC license, folder `lib/pqcrypto-compat`, only the parts for X-Wing, ML-KEM-768 and ML-DSA-65). It is written in pure PHP and has not been independently audited. That is why the feature is optional and always hybrid: X-Wing contains X25519, and Hive v3 checks Ed25519 next to ML-DSA-65. `wp tegatai pq-selftest` checks known answers, round trips and rejected manipulations on your server.

### What happens when I deactivate the plugin?

The server rules are removed (the nginx include file is replaced by an empty stub, so nginx keeps starting) and the scheduled tasks are cleared. The rules are written again on activation.

### What does a backup contain?

* Database only (all tables of the database), no files
* Daily or weekly via WP-Cron, or manually
* Stored in `wp-content/uploads/tegatai-secure/backups/`, the newest 7 are kept (configurable)
* Streamed: rows are read one at a time, compressed and encrypted in 1 MB chunks, so memory use does not grow with the database size
* Consistent: all InnoDB tables are read in one snapshot transaction (like `mysqldump --single-transaction`), so they show the same point in time even while the site keeps writing. Tables without transactions (MyISAM etc.) are named in the dump and the log.
* A backup is written to a temporary file and only gets its final name when everything succeeded. On any error (disk full, database error) the temporary file is deleted, the error is logged, and old backups are not removed.
* Never unencrypted: without the PHP sodium extension no backup is written
* The download is a gzip-compressed SQL file with `DROP TABLE IF EXISTS` and `CREATE TABLE` per table; it can be imported with `mysql` or phpMyAdmin. Like mysqldump it sets `NO_AUTO_VALUE_ON_ZERO` (a stored `0` id stays `0`) and restores the session settings of the importing connection at the end; it imports under any SQL mode, also `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES`.
* **Only base tables** (structure and data) are saved. Views, triggers, stored routines and events are not. If the database has any, the dump names them at the top and the log shows them with each backup. WordPress itself uses none of them.

### How does the country lookup work?

Countries are looked up in the free "IP to Country Lite" database by [DB-IP](https://db-ip.com) (CC BY 4.0), read with the bundled MaxMind DB reader. Visitor IPs never leave the server.

* The database (a few MB) is stored in `wp-content/uploads/tegatai-secure/geoip/` and is only downloaded while the GeoIP block is on: by the daily maintenance job when it is missing or older than 30 days, or with **Download database** on the GeoIP tab.
* Behind a trusted proxy the `CF-IPCountry` header is used instead.
* Unknown countries, a missing database and an empty list never block anyone (fail open).
* Country codes can be separated by new lines, commas or spaces.

### What is sent to AbuseIPDB?

Banned IPs can be reported to [AbuseIPDB](https://www.abuseipdb.com) (Firewall → "Report bans to AbuseIPDB"). The API key goes into the secrets file as `TEGATAI_ABUSEIPDB_KEY`.

* Reported: honeypot URL, 404 instant ban, 404 scan, login traps, and bans received through The Hive
* Sent in the background via WP-Cron; a ban never waits for the API
* Only the IP, the category and the ban type are sent; no URLs, usernames or other request data
* Private and reserved IPs are never reported
* The same IP at most once per 15 minutes; on HTTP 429 sending pauses until the API allows it again

### What does WP Masking change?

* **Plugin and theme paths:** `/wp-content/plugins/<folder>/` and `/wp-content/themes/<theme>/` become `/assets/<name>/`. Names are set per plugin and theme; empty fields get a short automatic name.
* **WordPress core:** `/wp-includes/` → `/lib/`, `/wp-json/` → `/api/`, `admin-ajax.php` → `/ajax` (all names can be changed). `/wp-json/` keeps working.
* **Versions and identifiers:** removes `?ver=`, script and style ids, generator tags, RSD / wlwmanifest / shortlink / REST links, the emoji script, speculation rules and the `X-Pingback` header.
* **Hide file names:** masked files get a neutral name per file, e.g. `/assets/bar/css/kanri-bar.css` → `/assets/bar/css/t3f9a0c1d2e4`. Folders stay, so relative URLs in CSS and JS keep working. A changed file gets a new name.
* **Block original paths:** direct requests for the original paths of masked entries get a 404. Logged-in users and files loaded by the site's own pages keep access.

The web server maps the new paths back to the real files (static files only, never PHP). The rules are part of `tegatai-nginx.conf` (nginx) or of the Tegatai block in `.htaccess` (Apache, LiteSpeed).

### How are Hive messages protected?

* **v3 (post-quantum hybrid, optional):** every message is signed with Ed25519 and ML-DSA-65 (FIPS 204); both signatures must be valid. The payload is encrypted with XChaCha20-Poly1305 under a key from X-Wing (X25519 + ML-KEM-768, FIPS 203). The signatures are in the message body, not in a header. Both parts are hybrid, so the classical protection stays even if the post-quantum part had a flaw.
* **v2 (Ed25519):** every site has its own key pair. Messages are signed with the private key; the other sites only know the public key. The payload (IP, reason, level) is encrypted with `crypto_box` (X25519, derived from the same keys).
* Every message contains the recipient, a timestamp (±60 s) and a one-time request ID.
* Forward secrecy (v3): messages are encrypted to a daily key of the recipient that is deleted after two days.
* **v1 (HMAC-SHA256):** for sites without a key. A peer with an Ed25519 key is never accepted over HMAC.
* Endpoint: `/?rest_route=/tegatai/v1/hive/receive`. Redirects are not followed; a message only counts as delivered when the endpoint itself answers.
* Per-peer rate limit, ban duration and a never-ban allowlist. Firewall whitelists, private ranges, the server itself and IPs of logged-in admins (30 days) are never banned.

---

## External services

GeoIP lookups are local. Tegatai only contacts these services when the matching feature is used:

| Service | Feature | Data sent |
|---|---|---|
| `download.db-ip.com` | GeoIP database download (monthly, only while the GeoIP block is on) | none (plain download) |
| AbuseIPDB | ban reports (optional) | IP, category, ban type |
| Cloudflare Turnstile | anti-spam / login (optional) | Turnstile token |
| Google reCAPTCHA | anti-spam / login (optional, instead of Turnstile) | reCAPTCHA token |
| `api.wordpress.org` | core file check | WordPress version and locale |
| `downloads.wordpress.org` | plugin check (only when started) | slug and version of each plugin hosted on WordPress.org (private ones are never sent) |
| `wpvulnerability.net` | daily vulnerability check of core, plugins and themes (optional, off by default) | slugs of plugins and themes hosted on WordPress.org, WordPress version (private ones are never sent) |
| `www.spamhaus.org` | DROP block lists (twice a day, only while the block lists are on) | none (plain download) |
| `lists.blocklist.de` | attacker lists (twice a day, only while the block lists are on and the list is not off) | none (plain download) |
| `check.torproject.org` | Tor exit node list (twice a day, only while the block lists are on and the list is not off) | none (plain download) |
| your webhook URL | Discord / Slack notifications (optional) | event text, IP, user agent |
| e-mail / your webhook URL | daily log anchor (optional, off by default) | site, date, entry number, chain value |
| your own sites | The Hive (optional) | signed and encrypted ban messages; hourly status report to post-quantum peers |
| `api.github.com` | update check of the GitHub edition (admin, WP-Cron, WP-CLI) | request for the release information |

---

## Reporting a vulnerability

Please report security issues privately to `tegatai@anime-mitsuketa.tokyo`. See [SECURITY.md](SECURITY.md).

## License

GPL v2 or later.
