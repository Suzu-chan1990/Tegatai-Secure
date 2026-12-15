=== Tegatai Secure ===
Contributors: Saguya
Tags: security, firewall, malware scanner, hardening, 2fa
Requires at least: 7.2
Tested up to: 7.3
Requires PHP: 8.4
Stable tag: 2.3.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, login protection with 2FA, anti-spam, scanners, server rules, encrypted database backups and IP ban sharing between your own sites.

== Description ==

Security plugin for WordPress. It combines a firewall, login protection, anti-spam, server rules, HTTP headers, path masking, scanners, session control, encrypted database backups and IP ban sharing between your own sites.

Rules that the web server can enforce are written to `tegatai-nginx.conf` (nginx) or `.htaccess` (Apache, LiteSpeed), so those requests are blocked before PHP starts. Everything else runs inside WordPress. Every module can be switched on and off on its own.

= Requirements =

* WordPress 7.2 or newer
* PHP 8.4 or newer with OpenSSL and sodium; zlib for the GeoIP database
* nginx, Apache or LiteSpeed (Apache and LiteSpeed with mod_rewrite)
* WP-CLI to create the Hive and backup keys
* Optional post-quantum keys: 64-bit PHP (the code is bundled, no extension needed)

= Features =

**Dashboard**

* Security score with the reasons behind it and a list of recommended settings
* Recent security events and the most active blocked IPs of the last 24 hours
* Status widget on the WordPress dashboard

**Firewall**

* WAF: checks URL, query string and request body for SQL injection, script injection, path traversal and PHP code patterns. Users who may edit posts are not checked.
* Own regex rules (one per line, with a check against slow patterns) and a URL whitelist
* IP whitelist and blacklist (one IP per line)
* Bad bot filter (attack tools and scripted clients) and optional blocks for AI crawlers and SEO crawlers. A separate switch lets AI assistants open a page when a person asks them to (Claude-User, ChatGPT-User, Perplexity-User) while training crawlers stay blocked. Real search engine bots are verified by reverse DNS and let through.
* Rate limit: 180 requests per minute, 60 for AJAX and API requests, then HTTP 429
* 404 trap: 20 not-found requests within 5 minutes ban the IP for 1 hour. Requests for typical scanner targets (`.env`, `phpmyadmin`, `shell.php` and others) ban it for 24 hours at once.
* Trap URL: a path listed as `Disallow` in `robots.txt`; a request for it bans the IP for 24 hours (part of the WAF)
* Upload guard: blocks uploads of executable files and scripts with a disguised extension
* Bans can be reported to AbuseIPDB (optional, see "External services")

**Login**

* Login limit: 5 failed logins within 15 minutes lock the IP for 1 hour
* Custom login URL, blocking of `wp-login.php` and hiding of `/wp-admin/` for logged-out visitors
* Two-factor authentication for administrators: email code, authenticator app (TOTP) or both; one-time backup codes to download
* Email warning on a login from an unknown device
* Dashboard only for administrators and editors
* Logout of administrators after 60 minutes without activity
* Switch off application passwords
* Email alerts and webhook alerts (Discord, Slack) for security events

**Anti-spam**

* Hidden honeypot field in the comment form and the login form
* Minimum fill time and referrer check for comments
* Maximum number of links per comment
* List of disposable email domains for comments and registration
* Cloudflare Turnstile or Google reCAPTCHA v2 / v3 (adjustable minimum score) for comments and login

**Threat intelligence** (opt-in)

* Public block lists downloaded twice a day and checked locally: Spamhaus DROP (always blocks), attackers of the last 48 hours from blocklist.de and Tor exit nodes (each off, login / XML-RPC / comments only, or the whole site)
* Visitor IPs are not sent anywhere; an outdated list (7 days) blocks nothing; logged-in admins, whitelisted IPs, the Hive allowlist and private networks are never blocked
* Known vulnerabilities of WordPress, the installed plugins and themes (WPVulnerability), shown on the Scanner tab and reported to the Hive peers

**GeoIP**

* Block or allow a list of countries, for the whole site or only for the login and XML-RPC
* Country lookup in a local database (DB-IP "IP to Country Lite"); visitor IPs are not sent anywhere
* Behind a trusted proxy (for example Cloudflare) the country header of the proxy is used
* Unknown countries and a missing database never block (fail open)

**Server rules** (written to the nginx file or `.htaccess`)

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

**HTTP headers**

X-Frame-Options, X-Content-Type-Options, X-XSS-Protection, HSTS (optionally with subdomains), Referrer-Policy, Permissions-Policy and a basic Content-Security-Policy.

**WP Masking**

* Plugin and theme folders appear as `/assets/<name>/`; the names can be set per plugin and theme
* `/wp-includes/`, `/wp-json/` and `admin-ajax.php` get their own paths
* Removes `?ver=` parameters, script and style ids, the generator tag, RSD, wlwmanifest, shortlink and REST links, the emoji script, speculation rules and the `X-Pingback` header
* Optional neutral file names per file and a 404 for the original paths
* New paths are only used after a test request returned the real file

**Hardening**

* Hides the WordPress version
* Switches off XML-RPC inside WordPress
* Switches off the theme and plugin file editor
* Blocks user enumeration through `?author=` for logged-out visitors
* Generic login error message instead of "wrong username" or "wrong password"
* Admin username trap: login attempts as `admin`, `administrator`, `root` or `webmaster` ban the IP for 24 hours, unless such an account exists
* Privilege guard: role changes to administrator by users who are not administrators are reverted
* Database cleanup on demand: expired transients, spam and trashed comments, post revisions, table optimization

**Scanners**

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
* Daily check of the installed plugins against WPVulnerability (optional, off by default)

**IP Prison**

List of active bans with reason, source (this site or a Hive peer) and expiry; single IPs can be released.

**Sessions**

* List of active sessions per user; end single sessions
* Session ends when the IP address or the browser changes (each optional)
* One session per user
* Maximum session length in minutes
* Successful logins are logged with user, role, IP and browser

**Backups**

* Database backups by hand or daily / weekly by WP-Cron; the newest 7 are kept
* Always encrypted: with a public-key backup key (X25519, XChaCha20-Poly1305) or with a secret from the secrets file
* Optional post-quantum backup key: X-Wing (X25519 + ML-KEM-768) in a separate key file
* Without SSH: create the post-quantum key file in the admin as a download and upload it yourself
* Recovery sheet: the post-quantum key split into three shares (any two restore it), printable with QR codes
* Consistent snapshot of InnoDB tables, low memory use (streamed in 1 MB chunks)
* Download as a gzip SQL file that imports with `mysql` or phpMyAdmin

**Secrets**

* Keys, API secrets, captcha secret keys and the webhook URL are read from a PHP file outside the web root or from `wp-config.php`, never from the database
* Status page with a ready shell command to create the file
* Sudo PIN (bcrypt hash) to show secrets in the admin

**Extras**

* REST API only for logged-in users
* Disable right-click and text copying on the front end
* Export and import of all settings as a JSON file

**Logs**

* Event log in its own database table (30 days, at most 5000 entries)
* Tamper-evident log: every entry is chained to the previous one (SHA-256); daily anchor by e-mail, webhook or to the Hive peers; check in the Logs tab or with `wp tegatai log-verify`
* Security timeline
* Terminal: live view of the traffic log in the browser

**API Guard** (separate page)

Protects your own endpoints (match by "contains", exact path or regex) with a static token or an HMAC signature, timestamp check, one-time request IDs, an IPv4 / IPv6 allowlist, a rate limit and a delay after failed authentication.

**The Hive** (separate page)

Shares IP bans between your own WordPress sites. Messages are signed with Ed25519 and encrypted (X25519); with the optional post-quantum key (v3) they are signed with Ed25519 and ML-DSA-65 and encrypted with X-Wing (X25519 + ML-KEM-768). Sites without a key can use HMAC-SHA256. A switch limits the Hive to post-quantum peers. Forward secrecy: every post-quantum node uses a new daily key for incoming messages and deletes it after two days. Network overview: every post-quantum node reports its versions, last backup, active bans, pending updates, warnings and its log anchors once an hour, shown as one table on the Hive page (the values of single columns can be hidden with Hide / Show). Per-peer rate limit, ban duration and a never-ban list; whitelisted, private and server IPs are never banned.

**WP-CLI**

`wp tegatai hive-keygen [--pq]`, `wp tegatai hive-pubkey [--pq]`, `wp tegatai backup-keygen [--pq]`, `wp tegatai pq-selftest`, `wp tegatai plugin-integrity`, `wp tegatai backup-key-shares`, `wp tegatai backup-key-restore` and `wp tegatai log-verify`.

= Data storage =

* Settings and the event log: WordPress database (own tables `tegatai_logs`, `tegatai_settings`, `tegatai_quarantine`)
* Backups, quarantine, logs, snapshots, GeoIP database, the nginx file and the daily Hive keys (deleted after two days): `wp-content/uploads/tegatai-secure/`, protected by `.htaccess`, `web.config` and nginx rules
* Secrets and keys: only in files that you create outside the web root, or in `wp-config.php`

= Reporting a vulnerability =

Please report security issues privately to `tegatai@anime-mitsuketa.tokyo`.

== Installation ==

1. Install the plugin from the WordPress plugin directory, or copy the plugin folder to `wp-content/plugins/tegatai-secure`.
2. Activate it under **Plugins**.
3. Open **Tegatai Secure** in the admin menu and switch on the modules you want.

= Server rules =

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

= Secrets file =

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

**Sudo PIN**

`TEGATAI_SUDO_PIN` is a bcrypt hash. The PIN unlocks the display of secrets in the admin (and the generator for new keys). Only the hash is stored, never the PIN.

= Backup key =

Backups are encrypted with a backup key (recommended) or with `TEGATAI_BACKUP_SECRET`. Tegatai never writes key files itself: `wp tegatai backup-keygen` prints the key file, and you redirect it into the file, **as the site's PHP-FPM user** (not as root). The Backups tab shows this command with the right paths:

```bash
mkdir -p /var/www/example.com/secrets && chmod 700 /var/www/example.com/secrets && (umask 077; wp tegatai backup-keygen --path=/var/www/example.com/htdocs > /var/www/example.com/secrets/tegatai-backup-key.php.new) && mv -n /var/www/example.com/secrets/tegatai-backup-key.php.new /var/www/example.com/secrets/tegatai-backup-key.php
```

* The key file lives next to `tegatai-secrets.php` (file `0600`, folder `0700`). `mv -n` never overwrites an existing key. Another location: `define('TEGATAI_BACKUP_KEY_FILE', '/path/tegatai-backup-key.php');`
* Every backup gets its own random key, which is sealed to the public key (X25519, `crypto_box_seal`). The data is encrypted in chunks with XChaCha20-Poly1305 (`crypto_secretstream`); changed, reordered or cut-off files are rejected.
* Tegatai never creates this key on its own. To replace a key, move the old file away first; older backups then need a copy of the old file.
* **Keep a copy of the key file outside the server.** Without it the backups cannot be decrypted.
* Optional: if the file only contains `public_key` (the `private_key` line removed and kept offline), the server can still write backups but cannot decrypt them. To download one decrypted, put the full file back for that time.

**Post-quantum backup key (optional, since 2.3.0)**

`wp tegatai backup-keygen --pq` prints a second, separate key file `tegatai-backup-pq-key.php` (the X25519 key file stays as it is). The Backups tab shows the command with the right paths:

```bash
mkdir -p /var/www/example.com/secrets && chmod 700 /var/www/example.com/secrets && (umask 077; wp tegatai backup-keygen --pq --path=/var/www/example.com/htdocs > /var/www/example.com/secrets/tegatai-backup-pq-key.php.new) && mv -n /var/www/example.com/secrets/tegatai-backup-pq-key.php.new /var/www/example.com/secrets/tegatai-backup-pq-key.php
```

* While this file is present, new backups use the format TGB5: X-Wing (X25519 + ML-KEM-768) gives a fresh shared key per backup, the data key is derived from it with HKDF-SHA256, the data itself is the same XChaCha20-Poly1305 stream.
* Older backups keep their format and their key; keep the old key files as long as you need those backups.
* The file holds a 32-byte seed (`xwing_seed`) and the public key. Without `xwing_seed` the server can still write backups but not decrypt them (seed kept offline). Other location: `define('TEGATAI_BACKUP_PQ_KEY_FILE', '/path/tegatai-backup-pq-key.php');`
* **Keep a copy of this key file outside the server as well.**

**Without SSH and recovery sheet (since 2.3.2)**

* **No SSH or WP-CLI:** "Create key file (download)" in the Backups tab creates a new key and offers `tegatai-backup-pq-key.php` as a download. Nothing is stored on the server; upload the file with SFTP or your host's file manager into the folder shown there.
* **Recovery sheet (2 of 3):** with the Sudo PIN, "Print recovery sheet" splits the seed into three shares (Shamir secret sharing over GF(256)) and opens a printable page with each share as text and QR code. Any two shares restore the key; one share alone reveals nothing. Each sheet is new (shares of different sheets cannot be combined); nothing is stored.
* **Restore:** "Restore key from two shares" (Backups tab) or `wp tegatai backup-key-restore <share1> <share2>` gives back the key file. Typing errors are caught by check digits.

Without a backup key, backups use the same XChaCha20-Poly1305 chunks with a key derived from `TEGATAI_BACKUP_SECRET` (secrets file). Without either, no backup is written. Older backups (AES-256-GCM from 1.5 to 2.1.0, AES-256-CBC before 1.5) can still be downloaded. AES-256-GCM files are decrypted in memory (PHP has no streaming GCM); for a very large one, the download says how much memory it needs. Decrypted downloads go through a temporary `0600` file in the backup folder, which is deleted right after.

= The Hive =

**Node keys**

Tegatai never creates or writes keys on its own. Create the key once per site, **as the site's PHP-FPM user** (not as root). `wp tegatai hive-keygen` prints the key file; the command shown on the Hive page redirects it into the file:

```bash
mkdir -p /var/www/example.com/secrets && chmod 700 /var/www/example.com/secrets && (umask 077; wp tegatai hive-keygen --path=/var/www/example.com/htdocs > /var/www/example.com/secrets/tegatai-hive-key.php.new) && mv -n /var/www/example.com/secrets/tegatai-hive-key.php.new /var/www/example.com/secrets/tegatai-hive-key.php
```

* The key file lives next to `tegatai-secrets.php` (file `0600`, folder `0700`). `mv -n` never overwrites an existing key; to replace one, move it away first (all peers then need the new public key).
* Other location: `define('TEGATAI_HIVE_KEY_FILE', '/path/tegatai-hive-key.php');`, or the key itself as `TEGATAI_HIVE_PRIVATE_KEY` in `wp-config.php`. If two sites share one secrets folder, give each its own `TEGATAI_HIVE_KEY_FILE`.
* The line for the other sites is printed by the command, shown on the Hive page and printed by `wp tegatai hive-pubkey`.

**Peer list**

On every site, list all other sites, one per line:

```text
https://site-a.example | ed25519:<public key of site A>
https://site-b.example | ed25519:<public key of site B>
https://old-site.example | tg_hmac_pair-secret        (no key yet, HMAC)
```

Sites can be switched one by one. To remove a site from the network, delete its line on the others. When all sites use keys, `TEGATAI_HIVE_SECRET` can be removed and strict peer mode switched on.

**Post-quantum keys (protocol v3, optional, since 2.3.0)**

`wp tegatai hive-keygen --pq` prints a separate key file `tegatai-hive-pq-key.php` with three 32-byte seeds (Ed25519, ML-DSA-65, X-Wing); the Ed25519 key file stays for peers that are not switched yet. Other location: `define('TEGATAI_HIVE_PQ_KEY_FILE', '/path/tegatai-hive-pq-key.php');`

The Hive page and `wp tegatai hive-pubkey --pq` show the line for the other sites. It is long (about 4,300 characters) because it holds three public keys:

```text
https://site-a.example | pq:<public keys of site A>
```

* A peer with a `pq:` line is only accepted over v3, never over v2 or HMAC.
* Switch peers one by one: a site can only use the `pq:` line of another site that runs 2.3.0 or newer and has created its post-quantum key.
* "Post-quantum only" (Hive page) sends to and accepts from `pq:` peers only.

**Forward secrecy (since 2.3.2)**

Every post-quantum node creates a new X-Wing key per day (UTC) for incoming messages, sends its public half to the v3 peers (inside the signed message) and deletes the seed after two days. Peers encrypt to this daily key; a key stolen later cannot decrypt older recorded messages. The daily seeds are kept in a private file of the data folder (random name, PHP guard, `0600`). Without a daily key of a peer (not announced yet, older version) the long-term key is used. The column "FS" of the network overview shows where it is active.

= WP Masking =

Activation:

1. Switch the options on and save the names.
2. nginx: reload nginx. Apache and LiteSpeed read the `.htaccess` at once.
3. Click **Check new paths**.

Tegatai requests every new path once and only uses paths that returned the real file, so a missing nginx reload does not break the site. New file names are found when pages are visited and checked every hour. On Apache and LiteSpeed the mapping is part of the Tegatai block in `.htaccess`.

= API Guard (HMAC) =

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

= WP-CLI =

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

== Frequently Asked Questions ==
= Where do I report security bugs found in this plugin? =
Please report security bugs found in the source code of the Tegatai Secure plugin through the [Patchstack Vulnerability Disclosure Program](https://patchstack.com/database/vdp/8a145cf4-b755-415b-8369-f7131a59554f). The Patchstack team will assist you with verification, CVE assignment, and notify the developers of this plugin.

= Do I have to change my web server configuration? =

With Apache or LiteSpeed the rules are written into `.htaccess`. With nginx, include `tegatai-nginx.conf` once in the `server` block and reload nginx after changing server rules or WP Masking.

= Does the plugin send visitor data to other services? =

GeoIP lookups are local. Other services are only contacted when the matching feature is switched on, see "External services".

= Where are the secrets stored? =

In a PHP file outside the web root or in `wp-config.php`, never in the database, see "Installation → Secrets file". Tegatai only reads these files; keys for The Hive and for backups are printed by WP-CLI and written by you.

= Is the post-quantum code audited? =

The post-quantum algorithms come from the bundled library paragonie/pqcrypto_compat (ISC license, folder `lib/pqcrypto-compat`, only the parts for X-Wing, ML-KEM-768 and ML-DSA-65). It is written in pure PHP and has not been independently audited. That is why the feature is optional and always hybrid: X-Wing contains X25519, and Hive v3 checks Ed25519 next to ML-DSA-65. `wp tegatai pq-selftest` checks known answers, round trips and rejected manipulations on your server.

= What happens when I deactivate the plugin? =

The server rules are removed (the nginx include file is replaced by an empty stub, so nginx keeps starting) and the scheduled tasks are cleared. The rules are written again on activation.

= What does a backup contain? =

* Database only (all tables of the database), no files
* Daily or weekly via WP-Cron, or manually
* Stored in `wp-content/uploads/tegatai-secure/backups/`, the newest 7 are kept (configurable)
* Streamed: rows are read one at a time, compressed and encrypted in 1 MB chunks, so memory use does not grow with the database size
* Consistent: all InnoDB tables are read in one snapshot transaction (like `mysqldump --single-transaction`), so they show the same point in time even while the site keeps writing. Tables without transactions (MyISAM etc.) are named in the dump and the log.
* A backup is written to a temporary file and only gets its final name when everything succeeded. On any error (disk full, database error) the temporary file is deleted, the error is logged, and old backups are not removed.
* Never unencrypted: without the PHP sodium extension no backup is written
* The download is a gzip-compressed SQL file with `DROP TABLE IF EXISTS` and `CREATE TABLE` per table; it can be imported with `mysql` or phpMyAdmin. Like mysqldump it sets `NO_AUTO_VALUE_ON_ZERO` (a stored `0` id stays `0`) and restores the session settings of the importing connection at the end; it imports under any SQL mode, also `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES`.
* **Only base tables** (structure and data) are saved. Views, triggers, stored routines and events are not. If the database has any, the dump names them at the top and the log shows them with each backup. WordPress itself uses none of them.

= How does the country lookup work? =

Countries are looked up in the free "IP to Country Lite" database by [DB-IP](https://db-ip.com) (CC BY 4.0), read with the bundled MaxMind DB reader. Visitor IPs never leave the server.

* The database (a few MB) is stored in `wp-content/uploads/tegatai-secure/geoip/` and is only downloaded while the GeoIP block is on: by the daily maintenance job when it is missing or older than 30 days, or with **Download database** on the GeoIP tab.
* Behind a trusted proxy the `CF-IPCountry` header is used instead.
* Unknown countries, a missing database and an empty list never block anyone (fail open).
* Country codes can be separated by new lines, commas or spaces.

= What is sent to AbuseIPDB? =

Banned IPs can be reported to [AbuseIPDB](https://www.abuseipdb.com) (Firewall → "Report bans to AbuseIPDB"). The API key goes into the secrets file as `TEGATAI_ABUSEIPDB_KEY`.

* Reported: honeypot URL, 404 instant ban, 404 scan, login traps, and bans received through The Hive
* Sent in the background via WP-Cron; a ban never waits for the API
* Only the IP, the category and the ban type are sent; no URLs, usernames or other request data
* Private and reserved IPs are never reported
* The same IP at most once per 15 minutes; on HTTP 429 sending pauses until the API allows it again

= What does WP Masking change? =

* **Plugin and theme paths:** `/wp-content/plugins/<folder>/` and `/wp-content/themes/<theme>/` become `/assets/<name>/`. Names are set per plugin and theme; empty fields get a short automatic name.
* **WordPress core:** `/wp-includes/` → `/lib/`, `/wp-json/` → `/api/`, `admin-ajax.php` → `/ajax` (all names can be changed). `/wp-json/` keeps working.
* **Versions and identifiers:** removes `?ver=`, script and style ids, generator tags, RSD / wlwmanifest / shortlink / REST links, the emoji script, speculation rules and the `X-Pingback` header.
* **Hide file names:** masked files get a neutral name per file, e.g. `/assets/bar/css/kanri-bar.css` → `/assets/bar/css/t3f9a0c1d2e4`. Folders stay, so relative URLs in CSS and JS keep working. A changed file gets a new name.
* **Block original paths:** direct requests for the original paths of masked entries get a 404. Logged-in users and files loaded by the site's own pages keep access.

The web server maps the new paths back to the real files (static files only, never PHP). The rules are part of `tegatai-nginx.conf` (nginx) or of the Tegatai block in `.htaccess` (Apache, LiteSpeed).

= How are Hive messages protected? =

* **v3 (post-quantum hybrid, optional):** every message is signed with Ed25519 and ML-DSA-65 (FIPS 204); both signatures must be valid. The payload is encrypted with XChaCha20-Poly1305 under a key from X-Wing (X25519 + ML-KEM-768, FIPS 203). The signatures are in the message body, not in a header. Both parts are hybrid, so the classical protection stays even if the post-quantum part had a flaw.
* **v2 (Ed25519):** every site has its own key pair. Messages are signed with the private key; the other sites only know the public key. The payload (IP, reason, level) is encrypted with `crypto_box` (X25519, derived from the same keys).
* Every message contains the recipient, a timestamp (±60 s) and a one-time request ID.
* Forward secrecy (v3): messages are encrypted to a daily key of the recipient that is deleted after two days.
* **v1 (HMAC-SHA256):** for sites without a key. A peer with an Ed25519 key is never accepted over HMAC.
* Endpoint: `/?rest_route=/tegatai/v1/hive/receive`. Redirects are not followed; a message only counts as delivered when the endpoint itself answers.
* Per-peer rate limit, ban duration and a never-ban allowlist. Firewall whitelists, private ranges, the server itself and IPs of logged-in admins (30 days) are never banned.

== External services ==

GeoIP lookups are local. The plugin only contacts these services when the matching feature is used:

* **DB-IP** (`download.db-ip.com`): monthly download of the free "IP to Country Lite" database while the GeoIP block is on. No visitor data is sent (plain download). [Terms of service](https://db-ip.com/tos.php), [privacy policy](https://db-ip.com/privacy.php). The database is licensed under CC BY 4.0.
* **AbuseIPDB** (`api.abuseipdb.com`): only when "Report bans to AbuseIPDB" is on and an API key is set. Sent per banned IP: the IP address, the category and the ban type. [Terms](https://www.abuseipdb.com/legal), [privacy policy](https://www.abuseipdb.com/privacy).
* **Cloudflare Turnstile** (`challenges.cloudflare.com`): only when Turnstile is switched on for anti-spam or login. The visitor's browser loads the Turnstile script from Cloudflare; the server sends the Turnstile token and the secret key to Cloudflare for verification. [Terms](https://www.cloudflare.com/website-terms/), [privacy policy](https://www.cloudflare.com/privacypolicy/).
* **Google reCAPTCHA** (`www.google.com/recaptcha`): only when reCAPTCHA is switched on for anti-spam or login (it switches Turnstile off). The visitor's browser loads the reCAPTCHA script from Google; the server sends the reCAPTCHA token and the secret key to Google for verification. [Terms](https://policies.google.com/terms), [privacy policy](https://policies.google.com/privacy).
* **WordPress.org** (`api.wordpress.org`): core file check against the official checksums. Sent: WordPress version and locale. [Privacy policy](https://wordpress.org/about/privacy/).
* **WordPress.org** (`downloads.wordpress.org`): plugin check against the official checksums, only when you start it (Core tab or WP-CLI). Sent: slug and version of each installed plugin that is hosted on WordPress.org; private plugins (unknown to WordPress.org or with their own "Update URI") are never sent. [Privacy policy](https://wordpress.org/about/privacy/).
* **WPVulnerability** (`www.wpvulnerability.net`): optional daily vulnerability check of WordPress and the installed plugins and themes, **off by default** (Scanner tab). Only after you enable it: the slugs of the plugins and themes hosted on WordPress.org and the WordPress version are sent once a day. Plugins and themes that WordPress.org does not know (or that have their own "Update URI") are never sent. [Privacy policy](https://www.wpvulnerability.com/privacy/).
* **Spamhaus** (`www.spamhaus.org`): download of the DROP lists twice a day, only while "Use public block lists" is on (Firewall tab). No data is sent (plain download). [DROP terms](https://www.spamhaus.org/drop/terms/), [privacy notice](https://www.spamhaus.org/privacy-notice/).
* **blocklist.de** (`lists.blocklist.de`): download of the login brute force and Apache attacker lists twice a day, only while the block lists are on and this list is not set to "Off". No data is sent (plain download). [Website](https://www.blocklist.de/en/index.html).
* **Tor Project** (`check.torproject.org`): download of the list of Tor exit nodes twice a day, only while the block lists are on and this list is not set to "Off" (off by default). No data is sent (plain download). [Website](https://www.torproject.org/).
* **Your webhook URL** (Discord or Slack, optional): event text, IP address and user agent of the logged event are sent to the URL you enter. [Discord terms](https://discord.com/terms), [Discord privacy policy](https://discord.com/privacy), [Slack terms](https://slack.com/terms-of-service), [Slack privacy policy](https://slack.com/privacy-policy).
* **Daily log anchor** (optional, off by default): sent by e-mail to the admin address and/or to your webhook URL. Contains the site, date, log entry number and chain value.
* **Your own sites** (The Hive): signed and encrypted ban messages are sent to the sites in your peer list; post-quantum peers also get the hourly status report of the network overview (can be switched off).

== Screenshots ==

1. Dashboard
2. Firewall
3. Login protection
4. Server rules
5. WP Masking
6. Scanners
7. Secrets
8. The Hive
9. API Guard
10. Terminal (live traffic log)
11. IP Prison

== Changelog ==

= 2.3.4 =
* Threat intelligence (opt-in, Firewall tab): public block lists downloaded twice a day and checked locally with a binary search, visitor IPs never leave the server. Spamhaus DROP (IPv4 + IPv6) always blocks; blocklist.de attackers of the last 48 hours (default: login, XML-RPC and comments) and Tor exit nodes (default: off) can be set per list. Private networks and entries wider than /8 (IPv4) or /16 (IPv6) are never taken over; a list older than 7 days blocks nothing; a failed download keeps the previous list. Logged-in admins, whitelisted IPs and the Hive allowlist pass. WP-CLI: `wp tegatai feeds-update`, `wp tegatai feeds-check <ip>`.
* Vulnerability check (WPVulnerability) extended: only plugins and themes hosted on WordPress.org are looked up (taken from the WordPress update check; private ones and those with their own "Update URI" are never sent and listed as not checked), WordPress core and themes are checked as well, results are stored and listed on the Scanner tab (severity, CVE, fix version), new findings go to the log and the timeline, a "Check now" button and `wp tegatai vuln-check`. Answers are cached for 12 hours. The Hive status reports the warning "known vulnerabilities in installed software".
* Bakkuappu (2.0.8 or newer) working together, through its public interface only: while Bakkuappu backs up reliably (key, schedule, last job not failed, a backup younger than 8 days), scheduled Tegatai backups pause and resume by themselves as soon as that is no longer true (switch "Keep scheduled Tegatai backups"). On a security incident (file quarantined, log chain broken) Tegatai asks Bakkuappu for a database snapshot, at most one every 6 hours. "Back up database now" in the Backup tab; failed Bakkuappu jobs and restores appear in the Tegatai log and timeline; the security score counts reliable Bakkuappu backups.
* Scanner tab redesigned: status, actions, settings and exclusions side by side, the findings of the last scan as a full-width table (scrollable), the vulnerability overview grouped into "Checked", "Sent, no answer" and "Not sent". WordPress development versions (e.g. 7.3-alpha) are looked up by their release number; an unknown version counts as "no entries" instead of an error.
* Plugin file check (Core tab): like the vulnerability check, only plugins hosted on WordPress.org are sent to downloads.wordpress.org; private plugins are listed as "not on WordPress.org" and never sent.
* Vulnerability check: an overview on the Scanner tab and in `wp tegatai vuln-check` lists every component with what was sent for it, which lookups got no answer (with the reason) and which stayed private.
* Plugin Check: the plugin file check no longer calls set_time_limit(); in a web request it stops shortly before the PHP time limit and marks the rest as "not checked" (checksums already fetched are cached). Nonce checks of the recovery forms are now in the functions that read the form fields.

= 2.3.3 =
* The Hive network overview: new column Bakkuappu. Nodes with the Bakkuappu backup plugin report its version, the newest database and files backup, number and size of the backups, key mode, schedule and the result of the last job (no paths, no secrets). New warnings "last Bakkuappu job failed" and "Bakkuappu vault reachable from the web". A recent Bakkuappu database backup also counts for "no backup for 8 days".
* The Hive network overview is more compact: small eye icons instead of "Hide" buttons, short dates (full date as tooltip), tighter rows without line breaks, Bakkuappu details on two lines.

= 2.3.2 =
* Backups: create the post-quantum key file without SSH (download in the Backups tab), recovery sheet with three shares of which any two restore the key (Shamir 2 of 3, QR codes, check digits), restore from two shares in the admin or with wp tegatai backup-key-restore. New: wp tegatai backup-key-shares.
* Tamper-evident log: entries are chained with SHA-256; daily anchor (optional by e-mail or webhook, and to post-quantum Hive peers, which notice a rewritten history); "Verify log chain" in the Logs tab and wp tegatai log-verify.
* The Hive forward secrecy: daily X-Wing keys per node, announced over v3 and deleted after two days.
* Network overview: the values of single columns can be hidden and shown again (Hide / Show, remembered per browser); new columns FS and Log.
* Site Health: check whether the web server offers post-quantum TLS (X25519MLKEM768).
* Server rules: when the Bakkuappu backup plugin is active, its vault folder (BAKKUAPPU_VAULT_PATH or uploads/bakkuappu) is detected and denied in the .htaccess block and the nginx file as well, as long as it lies inside the web root. The Server tab checks over HTTP whether the folder is closed.

= 2.3.1 =
* Plugin integrity (Core tab and wp tegatai plugin-integrity): compares the files of the installed plugins with the official checksums of WordPress.org and lists modified, missing and extra files. Read only; plugins not hosted on WordPress.org are shown as not checkable.
* The Hive network overview: every node with a post-quantum key sends a short status to its v3 peers once an hour (versions, last backup, active bans, pending updates, warnings; no personal data, secrets or paths). The Hive page shows all nodes in one table, with "Send my status now". Status reports are only accepted over v3; switch "Share status with peers".
* One-time keys (Hive, API Guard) are scoped to the site in APCu and the object cache, so sites of the same PHP-FPM pool no longer block each other.

= 2.3.0 =
* Post-quantum backups (optional): new backup format TGB5 with X-Wing (X25519 + ML-KEM-768). Key file tegatai-backup-pq-key.php, created with wp tegatai backup-keygen --pq; older backups and key files stay unchanged.
* The Hive protocol v3 (optional): messages signed with Ed25519 and ML-DSA-65 (both must be valid) and encrypted with X-Wing. Separate key file tegatai-hive-pq-key.php (wp tegatai hive-keygen --pq), peer lines "URL | pq:…". A pq peer is never accepted over v2 or HMAC. New switch "Post-quantum only".
* New WP-CLI command wp tegatai pq-selftest; status lines in the Backups tab and on the Hive page.
* Bundled library paragonie/pqcrypto_compat (ISC), only the parts that are used. Pure PHP, not independently audited; both uses are hybrid with the existing X25519/Ed25519.
* Plugin URI: https://anime-mitsuketa.tokyo/

= 2.2.11 =
* Secrets tab: the command for the secrets file is no longer part of the page. It is only offered when something has to be done (file missing, values from an older version in the database, no backup secret yet) and is loaded from the server after the Sudo PIN. A complete secrets file shows no values at all.

= 2.2.10 =
* Secrets file: there is no default location anymore. The path is set in wp-config.php with define('TEGATAI_SECRETS_FILE', '/path/outside/webroot/tegatai-secrets.php'); without it the file is not read. A notice on the Tegatai screens and the plugins screen explains this. Sites that used the former default location secrets/tegatai-secrets.php one folder above WordPress have to add that path.
* The captcha script (Turnstile, reCAPTCHA) is loaded only on pages that show a comment form, no longer on every post and page.
* Core file check: uses get_core_checksums() and no longer loads wp-admin/includes/update.php itself.
* Firewall counters of the file cache: random folder and file names per site instead of names derived from the IP address.
* .htaccess: moving the Tegatai block in front of the WordPress block now happens under a file lock; a failed write is reported in the Server tab.
* Prefixes: cache and nonce keys of The Hive and the API Guard start with tegatai_ instead of tg_.

= 2.2.9 =
* New switch "Allow AI User Fetches" in the WAF Firewall tab. With "Block AI Bots" on, AI assistants could not open a page even when a person asked them to (Claude-User, ChatGPT-User, Perplexity-User), because "claude", "anthropic" and "chatgpt-user" matched every agent of these services. When the switch is on, these user-initiated fetchers pass the WAF and the server bot rules (nginx and Apache); training crawlers such as ClaudeBot and GPTBot stay blocked. Off by default.

= 2.2.8 =
* Content Security Policy (basic): adds `upgrade-insecure-requests`. Browsers now switch http:// images, scripts and styles of the page to https:// before the policy is checked. Firefox blocked such http:// images (empty images), while Chrome upgraded them on its own. The server rules are written again once after the update (nginx: reload nginx afterwards).

= 2.2.7 =
* The data folder uploads/tegatai-secure/ (logs, backups, server, geoip) is now checked on every admin, cron and WP-CLI request and created again when it is missing; folders of older versions are moved in completely. Before, a failed first attempt was marked as done and never repeated, so the nginx file could be missing at the path the Server tab named. Failures are shown with the reason and retried every ten minutes.
* A missing nginx rules file is written again right away.
* The Server tab shows whether nginx actually uses the rules file (HTTP check) and offers a button that removes the old uploads/tegatai-server/ folder of 2.2.1 once nginx no longer needs it. The Backups tab shows the storage folder.
* Sites whose uploads folder is also the plugins folder get the data folder uploads/tegatai-secure-data/ instead of writing into the plugin folder.

= 2.2.6 =
* New optional headers Cross-Origin-Opener-Policy (same-origin-allow-popups) and Cross-Origin-Resource-Policy (same-site). X-XSS-Protection now sends "0", as recommended today.

= 2.2.5 =
* HTTP security headers now also reach responses without PHP: pages from a page cache (Kyasshu, WP Rocket, WP Super Cache, W3 Total Cache, LiteSpeed Cache …), static files and the admin / login screens. The enabled headers are written into the nginx file (add_header, with fastcgi_hide_header so PHP's copy is dropped) and into the .htaccess block (Header unset + Header always set). Permissions-Policy no longer lists interest-cohort.

= 2.2.4 =
* Direct requests for PHP files in plugins and themes: new exception list under Server → Custom Protection → "PHP Exceptions" (one file per line, a trailing / allows a folder). Preset: LiteSpeed Cache guest mode (guest.vary.php), Matomo for WordPress (app/index.php, app/matomo.php, app/piwik.php) and Burst Statistics (endpoint.php). New switch "Allow direct PHP in Plugins & Themes" (off by default) for plugins that still fail. Both apply to the nginx file and to .htaccess.

= 2.2.3 =
* Apache / LiteSpeed: the .htaccess block now has the same rules as the nginx file (directory listings, sensitive and system files, XML-RPC, protected folders, blocked files, hotlink protection, data folder, no direct PHP requests in plugins and themes). Before, most server switches were read under wrong option names and had no effect on Apache. The block is placed in front of WordPress' own block, so the bot filter also covers pages, and it only uses mod_rewrite (no 500 error where "Options" or "Require" are not allowed in .htaccess). The Server tab shows the result of the .htaccess write.
* WP Masking works on Apache and LiteSpeed: the new paths, the hidden file names and the block of the original paths are part of the Tegatai block in .htaccess.

= 2.2.2 =
* Secrets are never stored in the database: API sync secret, backup secret, Hive shared secret, captcha secret keys and the alert webhook URL come from the secrets file or wp-config.php. Values that older versions stored in the database are offered in the secrets-file command and deleted once moved.
* Tegatai no longer writes PHP files: the secrets file and the Hive/backup key files are created by the administrator (commands in the admin); WP-CLI only prints the key files.
* WPVulnerability check is opt-in (off by default).
* IP/Browser Guard uses the session data of WordPress itself (WP_Session_Tokens); nothing derived from the session token is stored.
* Core integrity: check only; damaged core files are restored with Dashboard > Updates > "Re-install version".
* Quarantine: file contents are kept in the database table `{prefix}tegatai_quarantine` and the file is deleted; quarantined files can be downloaded, not written back.
* Data folder: `uploads/tegatai-secure/` (logs, backups, server, geoip) with unguessable names for private files; a warning appears when the folder is reachable from the web. On nginx the rules file always contains `location ^~` blocks for the data folder, which take precedence over the regex locations of the server block (e.g. static file rules); the file is written on activation on every nginx server, and a rules file of 2.2.1 in uploads/tegatai-server/ is kept up to date as well. nginx include path: `uploads/tegatai-secure/server/tegatai-nginx.conf`.
* Scanner: scans content, plugins, must-use plugins, themes and uploads at their real locations; snapshot keys relative to each root (create a new snapshot after the update).
* Backups read the database through $wpdb (paged), no direct mysqli calls.
* WP Masking uses the template enhancement output buffer of WordPress 6.9+ instead of its own output buffer.
* All admin CSS and JavaScript moved into files, loaded only on Tegatai's own screens; captcha scripts are enqueued.
* Request data ($_SERVER, redirects, imports) is validated and sanitized; prefix "tegatai_" for all stored names (existing data is renamed automatically).
* Settings registered with a schema-based sanitize callback.
* readme: the description lists all features; setup steps are under Installation, technical details in the FAQ.

= 2.2.1 =
* Activation: the logs table version is only recorded when the table really exists, so a failed `dbDelta()` is retried.
* AbuseIPDB: queued reports are discarded when reporting is switched off; the background worker checks the opt-in on every run.
* WP Masking: automatic aliases and hidden file names use an own random key instead of the WordPress authentication salts. File names from the old scheme are discarded once.
* Removed the passwordless magic link login and the temporary admin accounts. Temporary accounts created by older versions still expire and are deleted by the daily cleanup.
* 2FA: the code step is only accepted after a successful password login and can only be completed once.
* 2FA backup codes: 10 one-time codes per user (stored as password hashes), shown once after generation with download, copy and print. Usable in every 2FA mode; using one sends an email to the account owner.
* nginx rules file moved to `uploads/tegatai-server/tegatai-nginx.conf` (old file locations are no longer written).
* `.htaccess` location is determined with `get_home_path()`, plugin paths with `plugin_dir_path()` / `plugin_dir_url()`; the quarantine moved to the uploads directory.
* Admin styles are scoped to the plugin's own screens; frontend content protection uses the script/style API.

= 2.2.0 =
* Google reCAPTCHA (v2 checkbox or v3 score) for login and comments, as an alternative to Cloudflare Turnstile. Only one captcha can be active: switching one on switches the other off.

= 2.1.4 =
* Release for the WordPress.org plugin directory: the GitHub updater was removed, updates come from WordPress.org.
* Translations are loaded by WordPress (no `load_plugin_textdomain()` call).
* Files are deleted with `wp_delete_file()`; documented exceptions for streamed backup files.
* Plugin name is "Tegatai Secure" everywhere.

= 2.1.3 =
* Backups: consistent snapshot, BIT columns, safer decryption.

= 2.1.2 =
* Backups: SQL modes on export and import.

= 2.1.1 =
* Backups: streaming and fail closed.

= 2.1.0 =
* Local GeoIP, backup keys, IP Prison.

Older versions: see the [full changelog](https://github.com/Suzu-chan1990/Tegatai-Secure).

== Upgrade Notice ==

= 2.3.4 =
New: public block lists (opt-in, Firewall tab) and an extended vulnerability check for core, plugins and themes (Scanner tab).

= 2.3.3 =
Bakkuappu column in the Hive network overview. Update all Hive sites so their reports include it.

= 2.3.2 =
Recovery sheet for the post-quantum backup key, tamper-evident log, forward secrecy for The Hive and a post-quantum TLS check in Site Health. The log table gets a new column on the first admin request.

= 2.3.1 =
Plugin check against the WordPress.org checksums and a network overview for The Hive. Update all Hive sites so their status reports are accepted.

= 2.3.0 =
Optional post-quantum keys for backups and The Hive (v3). Nothing changes until you create the new key files; existing keys and backups stay as they are.

= 2.2.11 =
The Secrets tab no longer shows secret values in the page; the file command needs the Sudo PIN.

= 2.2.10 =
The secrets file is only read when its path is set in wp-config.php: define('TEGATAI_SECRETS_FILE', '/path/to/tegatai-secrets.php'). If you used the former default location, add that path before or right after updating.

= 2.2.9 =
New switch to let AI assistants open pages on a user's request while AI training crawlers stay blocked. Off by default.

= 2.2.7 =
The data folder and the nginx file are created again when they are missing. nginx: point the include line to the path shown in the Server tab only once that file exists, test with nginx -t, then reload.

= 2.2.6 =
New Cross-Origin headers; X-XSS-Protection sends "0". nginx: reload nginx after the update.

= 2.2.5 =
Security headers work with page caches. nginx: reload nginx after the update.

= 2.2.4 =
Plugins with their own PHP endpoint (LiteSpeed Cache guest mode, Matomo, Burst Statistics) work again with the server rules. Add further files under Server → PHP Exceptions.

= 2.2.3 =
Apache / LiteSpeed: the .htaccess block of Tegatai is rewritten with the full rule set and moved in front of the WordPress block. Direct requests for PHP files in plugins and themes are now blocked there too (as on nginx). WP Masking now also works on Apache and LiteSpeed.

= 2.2.2 =
Secrets are no longer kept in the database: move them into the secrets file with the command in the Secrets tab. nginx users: change the include line to uploads/tegatai-secure/server/tegatai-nginx.conf. Create a new scanner snapshot.

= 2.1.4 =
First release in the WordPress.org plugin directory. Updates now come from WordPress.org.
