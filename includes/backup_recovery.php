<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception messages are caught and escaped by the callers

/**
 * Shamir secret sharing over GF(256) (2 of 3) for the 32-byte post-quantum backup seed.
 *
 * Share text: TGS1-<key id>-<split id>-<index>-<seed share, base32 in groups of 4>-<check>
 *   key id   first 8 hex digits of SHA-256 of the X-Wing public key (which key the share belongs to)
 *   split id 4 random hex digits per split, so shares of two different printouts are not mixed
 *   check    first 4 hex digits of SHA-256 of everything before it (typing errors)
 * Any two shares of one split give back the seed; one share alone reveals nothing about it.
 */
class Tegatai_Shamir {
    private static $exp = null;
    private static $log = null;

    private static function tables() {
        if (self::$exp !== null) return;
        self::$exp = array_fill(0, 512, 0);
        self::$log = array_fill(0, 256, 0);
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            self::$exp[$i] = $x;
            self::$log[$x] = $i;
            // multiply by the generator 3 in GF(2^8) with the AES polynomial 0x11b
            $x2 = $x << 1;
            if ($x2 & 0x100) $x2 ^= 0x11b;
            $x = $x2 ^ $x;
        }
        for ($i = 255; $i < 512; $i++) self::$exp[$i] = self::$exp[$i - 255];
    }

    private static function mul($a, $b) {
        if ($a === 0 || $b === 0) return 0;
        return self::$exp[self::$log[$a] + self::$log[$b]];
    }

    private static function div($a, $b) {
        if ($a === 0) return 0;
        return self::$exp[(self::$log[$a] - self::$log[$b] + 255) % 255];
    }

    /** @return array<int,string> x => share bytes (x = 1, 2, 3) */
    public static function split($secret) {
        self::tables();
        $coef = random_bytes(strlen($secret));
        $out = [1 => '', 2 => '', 3 => ''];
        for ($i = 0, $n = strlen($secret); $i < $n; $i++) {
            $s = ord($secret[$i]);
            $a = ord($coef[$i]);
            foreach ([1, 2, 3] as $x) $out[$x] .= chr($s ^ self::mul($a, $x));
        }
        return $out;
    }

    public static function combine($x1, $y1, $x2, $y2) {
        self::tables();
        $d = $x1 ^ $x2;
        $l1 = self::div($x2, $d);
        $l2 = self::div($x1, $d);
        $out = '';
        for ($i = 0, $n = strlen($y1); $i < $n; $i++) {
            $out .= chr(self::mul(ord($y1[$i]), $l1) ^ self::mul(ord($y2[$i]), $l2));
        }
        return $out;
    }

    // --- Text format ---

    private const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    private static function b32enc($bin) {
        $bits = '';
        foreach (str_split($bin) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        $bits = str_pad($bits, (int) ceil(strlen($bits) / 5) * 5, '0');
        $out = '';
        foreach (str_split($bits, 5) as $chunk) $out .= self::B32[bindec($chunk)];
        return $out;
    }

    private static function b32dec($txt, $len) {
        $bits = '';
        foreach (str_split($txt) as $c) {
            $p = strpos(self::B32, $c);
            if ($p === false) return null;
            $bits .= str_pad(decbin($p), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split(substr($bits, 0, $len * 8), 8) as $byte) $out .= chr(bindec($byte));
        return strlen($out) === $len ? $out : null;
    }

    /** Key id of an X-Wing public key (8 hex digits). */
    public static function key_id($public_key) {
        return strtoupper(substr(hash('sha256', $public_key), 0, 8));
    }

    /** Three share texts for a 32-byte seed. */
    public static function shares_for_seed($seed, $public_key) {
        $kid = self::key_id($public_key);
        $sid = strtoupper(bin2hex(random_bytes(2)));
        $out = [];
        foreach (self::split($seed) as $x => $y) {
            $body = 'TGS1-' . $kid . '-' . $sid . '-' . $x . '-' . implode('-', str_split(self::b32enc($y), 4));
            $out[$x] = $body . '-' . strtoupper(substr(hash('sha256', $body), 0, 4));
        }
        return $out;
    }

    /** ['kid','sid','x','y'] or a WP_Error with a readable reason. */
    public static function parse($text) {
        $t = strtoupper(preg_replace('/\s+/', '', (string) $text));
        // Forgive look-alike characters when typed from paper: hex fields use 0/1, base32 uses O/I/B
        $parts = explode('-', $t);
        if (count($parts) === 18) {
            foreach ([1, 2, 17] as $i) $parts[$i] = strtr($parts[$i], 'OIL', '011');
            for ($i = 4; $i <= 16; $i++) $parts[$i] = strtr($parts[$i], '018', 'OIB');
            $t = implode('-', $parts);
        }
        if (!preg_match('/^TGS1-([0-9A-F]{8})-([0-9A-F]{4})-([1-3])-((?:[A-Z2-7]{4}-){12}[A-Z2-7]{4})-([0-9A-F]{4})$/', $t, $m)) {
            return new WP_Error('format', __('This is not a complete Tegatai recovery share (TGS1-…).', 'tegatai-secure'));
        }
        $body = substr($t, 0, -5);
        if (strtoupper(substr(hash('sha256', $body), 0, 4)) !== $m[5]) {
            return new WP_Error('check', __('The check digits of a share do not match: please compare it with the sheet again (typing error).', 'tegatai-secure'));
        }
        $y = self::b32dec(str_replace('-', '', $m[4]), 32);
        if ($y === null) return new WP_Error('format', __('This is not a complete Tegatai recovery share (TGS1-…).', 'tegatai-secure'));
        return ['kid' => $m[1], 'sid' => $m[2], 'x' => (int) $m[3], 'y' => $y];
    }

    /**
     * Seed and public key from two share texts.
     *
     * @return array{seed:string,public:string}|WP_Error
     */
    public static function restore($text1, $text2) {
        $a = self::parse($text1);
        if (is_wp_error($a)) return $a;
        $b = self::parse($text2);
        if (is_wp_error($b)) return $b;
        if ($a['kid'] !== $b['kid'] || $a['sid'] !== $b['sid']) {
            return new WP_Error('mix', __('The two shares come from different recovery sheets. Use two shares of the same sheet.', 'tegatai-secure'));
        }
        if ($a['x'] === $b['x']) {
            return new WP_Error('same', __('Both shares have the same number. Two different shares are needed.', 'tegatai-secure'));
        }
        $seed = self::combine($a['x'], $a['y'], $b['x'], $b['y']);
        try {
            $public = Tegatai_PQ::xwing_public($seed);
        } catch (\Throwable $e) {
            return new WP_Error('pq', $e->getMessage());
        }
        if (self::key_id($public) !== $a['kid']) {
            return new WP_Error('kid', __('The shares do not give the expected key (key id mismatch).', 'tegatai-secure'));
        }
        return ['seed' => $seed, 'public' => $public];
    }
}

/**
 * Backup key recovery for sites without SSH: creates the post-quantum key file as a download,
 * prints the recovery sheet (2 of 3 shares) and restores the key file from two shares.
 * Tegatai still never writes key files itself: the administrator uploads the downloaded file
 * into the secrets folder (SFTP or the host's file manager).
 */
class Tegatai_Backup_Recovery {
    public function __construct() {
        add_action('admin_post_tegatai_pq_keygen_download', [$this, 'keygen_download']);
        add_action('admin_post_tegatai_recovery_sheet', [$this, 'recovery_sheet']);
        add_action('admin_post_tegatai_recovery_restore', [$this, 'restore_download']);
    }

    private static function guard($action) {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Access Denied', 'tegatai-secure'), '', ['response' => 403]);
        check_admin_referer($action);
        nocache_headers();
    }

    /** The Sudo PIN is required wherever an existing secret would be shown. */
    private static function require_pin($action) {
        check_admin_referer($action); // also checked by guard(); repeated where the form field is read
        if (!defined('TEGATAI_SUDO_PIN') || !is_string(TEGATAI_SUDO_PIN) || TEGATAI_SUDO_PIN === '') {
            wp_die(esc_html__('Set a Sudo PIN in the secrets file first (Secrets tab). The recovery sheet shows the backup key and is only available with the PIN.', 'tegatai-secure'), '', ['response' => 403, 'back_link' => true]);
        }
        $pin = isset($_POST['pin']) ? sanitize_text_field(wp_unslash($_POST['pin'])) : '';
        if (!password_verify($pin, TEGATAI_SUDO_PIN)) {
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('SEC-WARN', 'Wrong Sudo PIN for the backup recovery sheet.');
            wp_die(esc_html__('Wrong Sudo PIN.', 'tegatai-secure'), '', ['response' => 403, 'back_link' => true]);
        }
    }

    private static function send_key_file($php) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="tegatai-backup-pq-key.php"');
        header('X-Content-Type-Options: nosniff');
        echo $php; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- file download (PHP key file), not HTML
        exit;
    }

    /** New post-quantum backup key as a file download. Nothing is stored on the server. */
    public function keygen_download() {
        self::guard('tegatai_pq_keygen_download');
        if (Tegatai_Backup::pq_keys()['public'] !== '') {
            wp_die(esc_html__('A post-quantum backup key already exists. Tegatai does not replace it.', 'tegatai-secure'), '', ['response' => 409, 'back_link' => true]);
        }
        $php = Tegatai_Backup::new_pq_key_file_content();
        if (is_wp_error($php)) wp_die(esc_html($php->get_error_message()), '', ['back_link' => true]);
        if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('BACKUP', 'Post-quantum backup key created as a download (not stored on the server).');
        self::send_key_file($php);
    }

    /** Printable recovery sheet with three shares of the installed seed (Sudo PIN). */
    public function recovery_sheet() {
        self::guard('tegatai_recovery_sheet');
        self::require_pin('tegatai_recovery_sheet');
        $keys = Tegatai_Backup::pq_keys();
        if ($keys['seed'] === '') {
            wp_die(esc_html__('The post-quantum backup key with xwing_seed is not on this server, so no recovery sheet can be made here.', 'tegatai-secure'), '', ['back_link' => true]);
        }
        $shares = Tegatai_Shamir::shares_for_seed($keys['seed'], $keys['public']);
        if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('BACKUP', 'Recovery sheet (2 of 3) printed for backup key ' . Tegatai_Shamir::key_id($keys['public']) . '.');
        $site = wp_parse_url(home_url(), PHP_URL_HOST);

        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>' . esc_html__('Tegatai backup key – recovery sheet', 'tegatai-secure') . '</title>';
        echo '<style>body{font-family:system-ui,sans-serif;max-width:820px;margin:24px auto;color:#111}h1{font-size:20px}p{font-size:13px;line-height:1.5}'
           . '.share{border:2px dashed #555;border-radius:8px;padding:14px;margin:18px 0;display:flex;gap:16px;align-items:center;page-break-inside:avoid}'
           . '.share svg{width:150px;height:150px;flex:none}.code{font-family:ui-monospace,monospace;font-size:14px;word-break:break-all;line-height:1.6}'
           . '.no{font-weight:700;font-size:15px;margin-bottom:6px}@media print{.hint{display:none}}</style></head><body>';
        echo '<h1>' . esc_html__('Tegatai backup key – recovery sheet', 'tegatai-secure') . '</h1>';
        echo '<p>' . esc_html(sprintf(/* translators: 1: site host, 2: key id, 3: date */ __('Site: %1$s · Key %2$s · Created %3$s', 'tegatai-secure'), $site, Tegatai_Shamir::key_id($keys['public']), wp_date('Y-m-d H:i'))) . '</p>';
        echo '<p>' . esc_html__('The post-quantum backup key is split into three shares. Any two shares restore the key (Backups tab: "Restore key from two shares", or wp tegatai backup-key-restore). One share alone reveals nothing. Cut the sheet apart and keep the shares in three different places, for example a drawer, a safe and with a trusted person. Shares of different sheets cannot be combined.', 'tegatai-secure') . '</p>';
        echo '<p class="hint"><strong>' . esc_html__('Print this page now (Ctrl+P). It is not stored anywhere; opening it again creates new shares.', 'tegatai-secure') . '</strong></p>';
        foreach ($shares as $x => $text) {
            $svg = class_exists('Tegatai_QR_SVG') ? Tegatai_QR_SVG::render($text, 4, 2) : '';
            echo '<div class="share">' . wp_kses($svg, ['svg' => ['xmlns' => true, 'viewbox' => true, 'width' => true, 'height' => true, 'shape-rendering' => true], 'rect' => ['x' => true, 'y' => true, 'width' => true, 'height' => true, 'fill' => true], 'path' => ['d' => true, 'fill' => true]]);
            echo '<div><div class="no">' . esc_html(sprintf(/* translators: %d: share number */ __('Share %d of 3', 'tegatai-secure'), $x)) . '</div><div class="code">' . esc_html($text) . '</div></div></div>';
        }
        echo '</body></html>';
        exit;
    }

    /** Key file from two shares, as a download. */
    public function restore_download() {
        self::guard('tegatai_recovery_restore');
        check_admin_referer('tegatai_recovery_restore'); // also checked by guard(); repeated where the form fields are read
        $s1 = isset($_POST['share1']) ? sanitize_text_field(wp_unslash($_POST['share1'])) : '';
        $s2 = isset($_POST['share2']) ? sanitize_text_field(wp_unslash($_POST['share2'])) : '';
        $r = Tegatai_Shamir::restore($s1, $s2);
        if (is_wp_error($r)) wp_die(esc_html($r->get_error_message()), '', ['response' => 400, 'back_link' => true]);
        if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('BACKUP', 'Backup key ' . Tegatai_Shamir::key_id($r['public']) . ' restored from two recovery shares (download).');
        self::send_key_file(Tegatai_Backup::pq_key_file_content($r['seed'], $r['public']));
    }

    /** Backups tab: recovery section (called from the admin screen). */
    public static function render_section() {
        if (!Tegatai_PQ::available()) return;
        $keys = Tegatai_Backup::pq_keys();
        $url = admin_url('admin-post.php');
        echo '<div style="margin-top:12px; padding:10px; border:1px solid #e5e7eb; border-radius:4px; font-size:12px;">';
        echo '<strong>' . esc_html__('Post-quantum key without SSH and recovery', 'tegatai-secure') . '</strong>';
        if ($keys['public'] === '') {
            echo '<p class="teg-switch-desc" style="display:block;">' . esc_html(sprintf(/* translators: %s: target path of the key file */ __('No SSH or WP-CLI? Download a new key file and upload it with SFTP or your host\'s file manager as %s. Nothing is stored on the server until you upload it.', 'tegatai-secure'), Tegatai_Backup::pq_key_file() !== '' ? Tegatai_Backup::pq_key_file() : 'tegatai-backup-pq-key.php')) . '</p>';
            echo '<form method="post" action="' . esc_url($url) . '" style="display:inline-block; margin-right:8px;">';
            wp_nonce_field('tegatai_pq_keygen_download');
            echo '<input type="hidden" name="action" value="tegatai_pq_keygen_download"><button class="button button-secondary">' . esc_html__('Create key file (download)', 'tegatai-secure') . '</button></form>';
        } elseif ($keys['seed'] !== '') {
            echo '<p class="teg-switch-desc" style="display:block;">' . esc_html__('Recovery sheet: splits the key into three shares, any two restore it. Needs the Sudo PIN and opens in a new tab for printing.', 'tegatai-secure') . '</p>';
            echo '<form method="post" action="' . esc_url($url) . '" target="_blank" style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">';
            wp_nonce_field('tegatai_recovery_sheet');
            echo '<input type="hidden" name="action" value="tegatai_recovery_sheet"><input type="password" name="pin" autocomplete="off" placeholder="' . esc_attr__('Sudo PIN', 'tegatai-secure') . '" class="teg-form-input" style="max-width:160px; margin:0;">';
            echo '<button class="button button-secondary">' . esc_html__('Print recovery sheet (2 of 3)', 'tegatai-secure') . '</button></form>';
        }
        echo '<details style="margin-top:10px;"><summary>' . esc_html__('Restore key from two shares', 'tegatai-secure') . '</summary>';
        echo '<form method="post" action="' . esc_url($url) . '" style="margin-top:8px;">';
        wp_nonce_field('tegatai_recovery_restore');
        echo '<input type="hidden" name="action" value="tegatai_recovery_restore">';
        echo '<input type="text" name="share1" autocomplete="off" spellcheck="false" placeholder="TGS1-…" class="teg-form-input" style="font-family:monospace;">';
        echo '<input type="text" name="share2" autocomplete="off" spellcheck="false" placeholder="TGS1-…" class="teg-form-input" style="font-family:monospace;">';
        echo '<button class="button button-secondary">' . esc_html__('Restore key file (download)', 'tegatai-secure') . '</button>';
        echo '<p class="teg-switch-desc" style="display:block;">' . esc_html__('Gives back tegatai-backup-pq-key.php; upload it into the secrets folder again.', 'tegatai-secure') . '</p>';
        echo '</form></details></div>';
    }
}
new Tegatai_Backup_Recovery();

if (defined('WP_CLI') && WP_CLI) {
    /**
     * Prints three recovery shares (2 of 3) of the installed post-quantum backup key.
     */
    WP_CLI::add_command('tegatai backup-key-shares', function () {
        $keys = Tegatai_Backup::pq_keys();
        if ($keys['seed'] === '') WP_CLI::error('The post-quantum backup key with xwing_seed is not on this server.');
        foreach (Tegatai_Shamir::shares_for_seed($keys['seed'], $keys['public']) as $x => $text) {
            WP_CLI::line($x . ': ' . $text);
        }
        WP_CLI::warning('Any two of these shares restore the key. Keep them in different places.');
    });

    /**
     * Restores the post-quantum backup key file from two recovery shares and prints it.
     *
     * ## OPTIONS
     *
     * <share1>
     * : First share (TGS1-…).
     *
     * <share2>
     * : Second share (TGS1-…).
     */
    WP_CLI::add_command('tegatai backup-key-restore', function ($args) {
        $r = Tegatai_Shamir::restore($args[0] ?? '', $args[1] ?? '');
        if (is_wp_error($r)) WP_CLI::error($r->get_error_message());
        WP_CLI::line(rtrim(Tegatai_Backup::pq_key_file_content($r['seed'], $r['public']), "\n"));
        WP_CLI::warning('Key file restored. Redirect this output into tegatai-backup-pq-key.php.');
    });
}
