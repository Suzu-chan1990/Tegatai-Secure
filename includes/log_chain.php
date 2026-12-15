<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Tegatai's own log table; live data, caching would hide changes

/**
 * Tamper-evident log: every entry of wp_tegatai_logs gets a chain value
 *   chain = SHA-256( previous chain . "\n" . id | time | type | ip | message | user agent )
 * so deleting or changing an entry in the middle breaks the chain from there on.
 *
 * Entries are sealed after they are written (end of the request, under a database lock, so
 * parallel requests cannot fork the chain). A daily anchor (entry id + chain value) is kept and,
 * if switched on, sent by e-mail and/or to the alert webhook; post-quantum Hive peers receive the
 * recent anchors with the status report. Whoever later rewrites the whole chain on the server
 * cannot change the copies that already left it.
 */
class Tegatai_Log_Chain {
    const OPTION_ANCHORS = 'tegatai_log_anchors';
    const OPTION_SETTINGS = 'tegatai_log_anchor_opts';

    private static $pending = false;

    public static function init() {
        add_action('tegatai_daily_maintenance', [__CLASS__, 'daily_anchor'], 20);
    }

    private static function table() {
        global $wpdb;
        return $wpdb->prefix . 'tegatai_logs';
    }

    /** The chain column exists from DB version 1.2 on. */
    public static function ready() {
        return version_compare((string) get_option('tegatai_db_version', '0'), '1.2', '>=');
    }

    /** Called after every log insert: seal at the end of the request. */
    public static function mark() {
        if (self::$pending || !self::ready()) return;
        self::$pending = true;
        add_action('shutdown', [__CLASS__, 'seal'], 5);
    }

    public static function link($prev, array $row) {
        return hash('sha256', $prev . "\n" . implode("\x1f", [
            (string) $row['id'], (string) $row['time'], (string) $row['type'],
            (string) $row['ip'], (string) $row['message'], (string) $row['user_agent'],
        ]));
    }

    /** Seals unsealed entries in id order. Skipped while another request holds the lock. */
    public static function seal($max_batches = 5) {
        global $wpdb;
        if (!self::ready()) return 0;
        $lock = 'tegatai_log_seal_' . $wpdb->prefix;
        if ((int) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 0)', $lock)) !== 1) return 0;
        $done = 0;
        try {
            $t = self::table();
            for ($b = 0; $b < max(1, (int) $max_batches); $b++) {
                $last = $wpdb->get_row($wpdb->prepare('SELECT id, chain FROM %i WHERE chain IS NOT NULL ORDER BY id DESC LIMIT 1', $t), ARRAY_A);
                $prev = $last ? (string) $last['chain'] : '';
                $after = $last ? (int) $last['id'] : 0;
                $rows = $wpdb->get_results($wpdb->prepare('SELECT id, time, type, ip, message, user_agent FROM %i WHERE id > %d AND chain IS NULL ORDER BY id ASC LIMIT 500', $t, $after), ARRAY_A);
                if (!$rows) break;
                foreach ($rows as $row) {
                    $prev = self::link($prev, $row);
                    $wpdb->update($t, ['chain' => $prev], ['id' => (int) $row['id']], ['%s'], ['%d']);
                    $done++;
                }
                if (count($rows) < 500) break;
            }
        } finally {
            $wpdb->query($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
        }
        return $done;
    }

    /** ['id' => int, 'hash' => string] of the newest sealed entry, or null. */
    public static function head() {
        global $wpdb;
        if (!self::ready()) return null;
        $r = $wpdb->get_row($wpdb->prepare('SELECT id, chain FROM %i WHERE chain IS NOT NULL ORDER BY id DESC LIMIT 1', self::table()), ARRAY_A);
        return $r ? ['id' => (int) $r['id'], 'hash' => (string) $r['chain']] : null;
    }

    /**
     * Recomputes the whole chain. The oldest remaining entry is taken as the start (older entries
     * are removed by the normal 30-day cleanup); every following entry must link to it.
     *
     * @return array{ok:bool,rows:int,unsealed:int,first_bad:int,anchors_bad:array,head:?array}
     */
    public static function verify() {
        global $wpdb;
        $res = ['ok' => true, 'rows' => 0, 'unsealed' => 0, 'first_bad' => 0, 'anchors_bad' => [], 'head' => null];
        if (!self::ready()) return $res;
        self::seal(20);
        $t = self::table();
        $prev = null;
        $after = 0;
        $chains = [];
        $unsealed_seen = false;
        do {
            $rows = $wpdb->get_results($wpdb->prepare('SELECT id, time, type, ip, message, user_agent, chain FROM %i WHERE id > %d ORDER BY id ASC LIMIT 1000', $t, $after), ARRAY_A);
            foreach ($rows as $row) {
                $after = (int) $row['id'];
                $res['rows']++;
                if ($row['chain'] === null || $row['chain'] === '') {
                    $res['unsealed']++;
                    $unsealed_seen = true;
                    continue;
                }
                // A sealed entry after an unsealed one: the chain was cut there
                if ($unsealed_seen && !$res['first_bad']) $res['first_bad'] = (int) $row['id'];
                if ($prev !== null && !hash_equals(self::link($prev, $row), (string) $row['chain']) && !$res['first_bad']) {
                    $res['first_bad'] = (int) $row['id'];
                }
                $prev = (string) $row['chain'];
                $chains[(int) $row['id']] = $prev;
                $res['head'] = ['id' => (int) $row['id'], 'hash' => $prev];
            }
        } while (count($rows) === 1000);

        // Stored anchors must still match the entries they point to (entries removed by the
        // 30-day cleanup cannot be checked any more).
        $min = $chains ? min(array_keys($chains)) : PHP_INT_MAX;
        foreach (self::anchors() as $a) {
            $id = (int) $a['id'];
            if (!empty($a['archived']) || $id < $min) continue;
            if (!isset($chains[$id]) || !hash_equals($chains[$id], (string) $a['hash'])) $res['anchors_bad'][] = $a;
        }
        $res['ok'] = !$res['first_bad'] && !$res['anchors_bad'];
        // Security incident (e.g. Bakkuappu makes a database snapshot)
        if (!$res['ok']) do_action('tegatai_incident', 'log_chain', $res['first_bad'] ? 'entry #' . (int) $res['first_bad'] : 'anchor mismatch');
        return $res;
    }

    /** Stored chain values of the given ids (for the Hive status). */
    public static function chain_at(array $ids) {
        global $wpdb;
        $ids = array_values(array_filter(array_map('intval', $ids)));
        if (!$ids || !self::ready()) return [];
        $out = [];
        foreach ($ids as $id) {
            $c = $wpdb->get_var($wpdb->prepare('SELECT chain FROM %i WHERE id = %d', self::table(), $id));
            if (is_string($c) && $c !== '') $out[$id] = $c;
        }
        return $out;
    }

    public static function anchors() {
        $a = get_option(self::OPTION_ANCHORS, []);
        return is_array($a) ? $a : [];
    }

    /** After "Clear Logs" the old anchors point to entries that no longer exist (ids restart). */
    public static function archive_anchors() {
        $all = self::anchors();
        foreach ($all as &$a) $a['archived'] = 1;
        unset($a);
        update_option(self::OPTION_ANCHORS, $all, false);
    }

    /** Ids of the recent anchors that still refer to the current log (for the Hive status). */
    public static function recent_anchor_ids($n = 7) {
        $ids = [];
        foreach (array_reverse(self::anchors()) as $a) {
            if (!empty($a['archived'])) continue;
            $ids[] = (int) $a['id'];
            if (count($ids) >= $n) break;
        }
        return $ids;
    }

    public static function settings() {
        $s = get_option(self::OPTION_SETTINGS, []);
        return array_merge(['email' => 0, 'webhook' => 0], is_array($s) ? $s : []);
    }

    /** Daily: seal, store the anchor and send it out if switched on. */
    public static function daily_anchor() {
        if (!self::ready()) return;
        self::seal(50);
        $head = self::head();
        if (!$head) return;
        $anchors = self::anchors();
        $last = end($anchors);
        if ($last && (int) $last['id'] === $head['id']) return; // nothing new since the last anchor
        $anchor = ['time' => time(), 'id' => $head['id'], 'hash' => $head['hash']];
        $anchors[] = $anchor;
        update_option(self::OPTION_ANCHORS, array_slice($anchors, -60), false);
        self::send_anchor($anchor);
    }

    private static function send_anchor(array $a) {
        $s = self::settings();
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        /* translators: 1: site host, 2: date, 3: log entry id, 4: chain value */
        $text = sprintf(__("Tegatai log checksum of %1\$s\nDate: %2\$s\nEntry: #%3\$d\nChain: %4\$s\n\nKeep this message. If the log is changed later, \"Verify log chain\" in the Logs tab no longer matches this value.", 'tegatai-secure'), $host, wp_date('Y-m-d H:i', $a['time']), $a['id'], $a['hash']);
        if (!empty($s['email'])) {
            /* translators: %s: site host */
            wp_mail(get_option('admin_email'), sprintf(__('Tegatai log checksum: %s', 'tegatai-secure'), $host), $text);
        }
        $webhook = !empty($s['webhook']) && function_exists('tegatai_secret') ? tegatai_secret('TEGATAI_ALERT_WEBHOOK') : '';
        if ($webhook !== '') {
            $url = esc_url_raw($webhook);
            if ($url && wp_http_validate_url($url)) {
                wp_remote_post($url, ['timeout' => 10, 'headers' => ['Content-Type' => 'application/json'], 'body' => wp_json_encode(['content' => $text, 'text' => $text])]);
            }
        }
    }

    /** Logs tab: settings, verification and the latest anchors. */
    public static function render_card() {
        if (!self::ready()) return;
        $verify = null;
        if (isset($_POST['tegatai_log_chain_save']) && check_admin_referer('tegatai_log_chain')) {
            update_option(self::OPTION_SETTINGS, ['email' => isset($_POST['anchor_email']) ? 1 : 0, 'webhook' => isset($_POST['anchor_webhook']) ? 1 : 0], false);
        }
        if (isset($_POST['tegatai_log_chain_verify']) && check_admin_referer('tegatai_log_chain')) {
            $verify = self::verify();
        }
        $s = self::settings();
        echo '<div class="teg-card" style="margin-top:16px;">';
        echo '<h3>' . esc_html__('Log Integrity', 'tegatai-secure') . '</h3>';
        echo '<p class="teg-switch-desc" style="display:block;">' . esc_html__('Every log entry is chained to the previous one (SHA-256). A deleted or changed entry breaks the chain. Once a day the current chain value (anchor) is stored and can be sent out by e-mail or to the alert webhook; post-quantum Hive peers receive it with the status report. Copies outside the server cannot be changed by an attacker.', 'tegatai-secure') . '</p>';
        echo '<form method="post">';
        wp_nonce_field('tegatai_log_chain');
        echo '<label style="display:block; margin:6px 0;"><input type="checkbox" name="anchor_email" value="1" ' . checked($s['email'], 1, false) . '> ' . esc_html(sprintf(/* translators: %s: admin e-mail address */ __('Send the daily anchor by e-mail to %s', 'tegatai-secure'), get_option('admin_email'))) . '</label>';
        $has_hook = function_exists('tegatai_secret') && tegatai_secret('TEGATAI_ALERT_WEBHOOK') !== '';
        echo '<label style="display:block; margin:6px 0;"><input type="checkbox" name="anchor_webhook" value="1" ' . checked($s['webhook'], 1, false) . ' ' . disabled(!$has_hook, true, false) . '> ' . esc_html__('Send the daily anchor to the alert webhook (TEGATAI_ALERT_WEBHOOK)', 'tegatai-secure') . '</label>';
        echo '<button class="button button-secondary" name="tegatai_log_chain_save" value="1">' . esc_html__('Save', 'tegatai-secure') . '</button> ';
        echo '<button class="button button-primary" name="tegatai_log_chain_verify" value="1">' . esc_html__('Verify log chain', 'tegatai-secure') . '</button>';
        echo '</form>';

        if (is_array($verify)) {
            if ($verify['ok']) {
                echo '<div style="padding:10px; background:#dcfce7; color:#15803d; border-radius:6px; font-size:12px; margin-top:10px;">✅ ' . esc_html(sprintf(/* translators: %d: number of log entries */ __('Chain intact: %d entries checked.', 'tegatai-secure'), $verify['rows'])) . '</div>';
            } else {
                echo '<div style="padding:10px; background:#fef2f2; color:#991b1b; border-radius:6px; font-size:12px; margin-top:10px;">⚠️ ';
                if ($verify['first_bad']) echo esc_html(sprintf(/* translators: %d: log entry id */ __('The chain breaks at entry #%d: entries before it were deleted or changed.', 'tegatai-secure'), $verify['first_bad'])) . ' ';
                if ($verify['anchors_bad']) echo esc_html(sprintf(/* translators: %d: number of anchors */ __('%d stored anchor(s) no longer match the log.', 'tegatai-secure'), count($verify['anchors_bad'])));
                echo '</div>';
            }
            if ($verify['head']) {
                echo '<p class="teg-switch-desc" style="display:block;">' . esc_html(sprintf(/* translators: 1: entry id, 2: chain value */ __('Current head: #%1$d · %2$s', 'tegatai-secure'), $verify['head']['id'], $verify['head']['hash'])) . '</p>';
            }
        }

        $anchors = array_reverse(array_slice(self::anchors(), -10));
        if ($anchors) {
            echo '<div class="teg-table" style="margin-top:10px;"><table class="widefat striped"><thead><tr><th>' . esc_html__('Date', 'tegatai-secure') . '</th><th>' . esc_html__('Entry', 'tegatai-secure') . '</th><th>' . esc_html__('Chain value', 'tegatai-secure') . '</th></tr></thead><tbody>';
            foreach ($anchors as $a) {
                echo '<tr' . (!empty($a['archived']) ? ' style="opacity:.5;"' : '') . '><td>' . esc_html(wp_date('Y-m-d H:i', (int) $a['time'])) . '</td><td>#' . (int) $a['id'] . '</td><td><code style="font-size:11px;">' . esc_html($a['hash']) . '</code></td></tr>';
            }
            echo '</tbody></table></div>';
        }
        echo '</div>';
    }
}
Tegatai_Log_Chain::init();

if (defined('WP_CLI') && WP_CLI) {
    /**
     * Verifies the chain of the Tegatai log and prints the current head.
     */
    WP_CLI::add_command('tegatai log-verify', function () {
        $r = Tegatai_Log_Chain::verify();
        if ($r['head']) WP_CLI::log(sprintf('Head: #%d %s', $r['head']['id'], $r['head']['hash']));
        if ($r['first_bad']) WP_CLI::warning(sprintf('Chain breaks at entry #%d.', $r['first_bad']));
        foreach ($r['anchors_bad'] as $a) WP_CLI::warning(sprintf('Anchor of %s (#%d) no longer matches.', gmdate('Y-m-d H:i', (int) $a['time']), (int) $a['id']));
        if (!$r['ok']) WP_CLI::error('Log chain is broken.');
        WP_CLI::success(sprintf('Chain intact: %d entries checked.', $r['rows']));
    });
}
