<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Public threat intelligence block lists, checked locally.
 *
 * The lists are downloaded twice a day into the data folder (threat/) and compiled into small
 * sorted binary files of IP ranges. Every request is looked up there with a binary search, so
 * visitor IPs never leave the server; the only external requests are the plain downloads.
 *
 *   drop      Spamhaus DROP (IPv4 + IPv6): networks run by criminals, always blocked.
 *   attackers blocklist.de (WordPress / web login brute force, Apache attacks of the last 48 h):
 *             blocked on login, XML-RPC and comment requests, or on the whole site.
 *   tor       Tor exit nodes: off, login / comments only, or the whole site.
 *
 * Fail open: a missing, broken or outdated list (older than MAX_AGE) blocks nothing. Private and
 * reserved networks are never taken from a list, logged-in administrators and the protected IPs
 * of the firewall and the Hive are never blocked.
 */
class Tegatai_Threat_Feeds {
    const CRON_HOOK = 'tegatai_threat_feeds_update';
    const OPTION    = 'tegatai_threat_feeds';
    const MAX_AGE   = 7 * DAY_IN_SECONDS;
    const MAX_BYTES = 8388608; // 8 MB per download
    const MAGIC     = 'TGF1';

    /** Feed definitions: download URLs, minimum plausible number of entries, modes. */
    const FEEDS = [
        'drop' => [
            'label' => 'Spamhaus DROP',
            'urls'  => ['https://www.spamhaus.org/drop/drop.txt', 'https://www.spamhaus.org/drop/dropv6.txt'],
            'min'   => 100,
        ],
        'attackers' => [
            'label' => 'blocklist.de',
            'urls'  => ['https://lists.blocklist.de/lists/bruteforcelogin.txt', 'https://lists.blocklist.de/lists/apache.txt'],
            'min'   => 50,
        ],
        'tor' => [
            'label' => 'Tor exit nodes',
            'urls'  => ['https://check.torproject.org/torbulkexitlist'],
            'min'   => 100,
        ],
    ];

    const MODES = ['off', 'login', 'all'];

    public static function init() {
        add_action(self::CRON_HOOK, [__CLASS__, 'update_all']);
        add_action('tegatai_daily_maintenance', [__CLASS__, 'ensure_schedule']);
        add_action('tegatai_setting_updated', [__CLASS__, 'on_setting_updated'], 10, 2);
        add_action('admin_post_tegatai_feeds_update', [__CLASS__, 'handle_update']);
    }

    /** Opt-in switch of the whole feature. */
    public static function enabled($ops = null) {
        if ($ops === null) $ops = tegatai_get_setting('tegatai_options', []);
        return is_array($ops) && !empty($ops['threat_feeds_enabled']);
    }

    /** Mode of a feed: 'off', 'login' or 'all'. Spamhaus DROP always blocks the whole site. */
    public static function mode($feed, $ops = null) {
        if ($feed === 'drop') return 'all';
        if ($ops === null) $ops = tegatai_get_setting('tegatai_options', []);
        $default = $feed === 'attackers' ? 'login' : 'off';
        $m = is_array($ops) ? (string) ($ops['threat_feed_' . $feed] ?? $default) : $default;
        return in_array($m, self::MODES, true) ? $m : $default;
    }

    public static function dir() {
        return tegatai_data_dir('threat');
    }

    private static function file($feed) {
        return self::dir() . '/' . $feed . '.bin';
    }

    // --- Scheduling ---

    public static function ensure_schedule() {
        if (!self::enabled()) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
            return;
        }
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 60, 'twicedaily', self::CRON_HOOK);
        }
    }

    public static function on_setting_updated($key, $value) {
        if ($key !== 'tegatai_options') return;
        if (!is_array($value) || empty($value['threat_feeds_enabled'])) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
            return;
        }
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 12 * HOUR_IN_SECONDS, 'twicedaily', self::CRON_HOOK);
        }
        // A feed without a current file (just switched on): fetch it with the next cron run
        foreach (array_keys(self::FEEDS) as $feed) {
            if (self::mode($feed, $value) !== 'off' && !self::fresh($feed)) {
                wp_schedule_single_event(time() + 5, self::CRON_HOOK);
                break;
            }
        }
    }

    public static function handle_update() {
        if (!current_user_can('manage_options')) wp_die('Access Denied', 403);
        check_admin_referer('tegatai_feeds_update');
        $r = self::update_all(true);
        $ok = !in_array(false, $r, true);
        wp_safe_redirect(admin_url('admin.php?page=tegatai-Secure&tab=firewall&msg=' . ($ok ? 'feeds_updated' : 'feeds_failed')));
        exit;
    }

    // --- Download and compile ---

    /**
     * Downloads all feeds that are switched on. A failed download keeps the previous file.
     *
     * @return array<string,bool> feed => success
     */
    public static function update_all($force = false) {
        $out = [];
        if (!self::enabled() && !$force) return $out;
        $ops = tegatai_get_setting('tegatai_options', []);
        $dir = self::dir();
        if (!wp_mkdir_p($dir) || !wp_is_writable($dir)) {
            foreach (array_keys(self::FEEDS) as $feed) self::status($feed, false, 'Folder not writable: ' . $dir);
            return array_fill_keys(array_keys(self::FEEDS), false);
        }
        tegatai_protect_directory($dir);
        foreach (self::FEEDS as $feed => $def) {
            if (self::mode($feed, $ops) === 'off') continue;
            $out[$feed] = self::update_feed($feed, $def);
        }
        return $out;
    }

    private static function update_feed($feed, array $def) {
        $text = '';
        foreach ($def['urls'] as $url) {
            $res = wp_remote_get($url, ['timeout' => 30, 'redirection' => 3, 'limit_response_size' => self::MAX_BYTES]);
            if (is_wp_error($res)) return self::status($feed, false, $url . ': ' . $res->get_error_message());
            $code = (int) wp_remote_retrieve_response_code($res);
            if ($code !== 200) return self::status($feed, false, $url . ': HTTP ' . $code);
            $text .= "\n" . (string) wp_remote_retrieve_body($res);
        }
        $ranges = self::parse($text);
        $count = count($ranges[4]) + count($ranges[6]);
        if ($count < (int) $def['min']) {
            return self::status($feed, false, sprintf('Only %d usable entries, the list is kept unchanged.', $count));
        }
        $bin = self::compile($ranges);
        $file = self::file($feed);
        $tmp = $file . '.new';
        if (file_put_contents($tmp, $bin, LOCK_EX) !== strlen($bin)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- binary file, written atomically
            wp_delete_file($tmp);
            return self::status($feed, false, 'Could not write ' . $tmp);
        }
        if (!rename($tmp, $file)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- atomic replace of the new list
            wp_delete_file($tmp);
            return self::status($feed, false, 'Could not replace ' . $file);
        }
        return self::status($feed, true, '', ['v4' => count($ranges[4]), 'v6' => count($ranges[6]), 'entries' => $count]);
    }

    private static function status($feed, $ok, $error = '', array $counts = []) {
        $all = get_option(self::OPTION, []);
        if (!is_array($all)) $all = [];
        $cur = is_array($all[$feed] ?? null) ? $all[$feed] : [];
        $cur['time'] = time();
        $cur['ok'] = (bool) $ok;
        $cur['error'] = $ok ? '' : substr((string) $error, 0, 300);
        if ($ok) {
            $cur['updated'] = time();
            $cur = array_merge($cur, $counts);
        }
        $all[$feed] = $cur;
        update_option(self::OPTION, $all, false);
        if (!$ok && class_exists('Tegatai_Logger')) Tegatai_Logger::log('INFO', 'Threat feed ' . $feed . ' not updated: ' . $cur['error']);
        return (bool) $ok;
    }

    /**
     * Turns list text into merged, sorted ranges of packed addresses.
     * Accepted per line: "1.2.3.0/24 ; SBL123", "1.2.3.4", "2001:db8::/32" (comments after ; or #).
     *
     * @return array{4: list<array{0:string,1:string}>, 6: list<array{0:string,1:string}>}
     */
    public static function parse($text) {
        $out = [4 => [], 6 => []];
        foreach (preg_split('/\r\n|\r|\n/', (string) $text) as $line) {
            $line = trim(preg_replace('/[;#].*$/', '', $line));
            if ($line === '') continue;
            $tok = preg_split('/\s+/', $line)[0];
            $r = self::range($tok);
            if ($r !== null) $out[$r[2]][] = [$r[0], $r[1]];
        }
        foreach ([4, 6] as $fam) {
            usort($out[$fam], static function ($a, $b) { return strcmp($a[0], $b[0]); });
            $merged = [];
            foreach ($out[$fam] as $r) {
                $n = count($merged);
                if ($n && strcmp($r[0], $merged[$n - 1][1]) <= 0) {
                    if (strcmp($r[1], $merged[$n - 1][1]) > 0) $merged[$n - 1][1] = $r[1];
                } else {
                    $merged[] = $r;
                }
            }
            $out[$fam] = $merged;
        }
        return $out;
    }

    /** [start, end, family] of an IP or CIDR (packed), or null for invalid, private or too wide entries. */
    private static function range($tok) {
        $prefix = null;
        if (strpos($tok, '/') !== false) {
            [$tok, $p] = explode('/', $tok, 2);
            if (!ctype_digit($p)) return null;
            $prefix = (int) $p;
        }
        if (!filter_var($tok, FILTER_VALIDATE_IP)) return null;
        // Private, loopback and reserved space is never blocked by a public list
        if (!filter_var($tok, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return null;
        $bin = inet_pton($tok);
        if ($bin === false) return null;
        $bits = strlen($bin) * 8;
        if ($prefix === null) $prefix = $bits;
        // Safety limit: no list entry may cover more than a /8 (IPv4) or /16 (IPv6)
        if ($prefix > $bits || $prefix < ($bits === 32 ? 8 : 16)) return null;
        $start = '';
        $end = '';
        for ($i = 0; $i < strlen($bin); $i++) {
            $keep = max(0, min(8, $prefix - $i * 8));
            $mask = $keep === 0 ? 0 : (0xFF << (8 - $keep)) & 0xFF;
            $byte = ord($bin[$i]);
            $start .= chr($byte & $mask);
            $end .= chr(($byte & $mask) | (~$mask & 0xFF));
        }
        return [$start, $end, $bits === 32 ? 4 : 6];
    }

    /** Binary file: magic, count4, count6, then start/end pairs (4+4 or 16+16 bytes). */
    private static function compile(array $ranges) {
        $bin = self::MAGIC . pack('NN', count($ranges[4]), count($ranges[6]));
        foreach ([4, 6] as $fam) {
            foreach ($ranges[$fam] as $r) $bin .= $r[0] . $r[1];
        }
        return $bin;
    }

    // --- Lookup ---

    /** True when the list of a feed exists and was renewed within MAX_AGE. */
    public static function fresh($feed) {
        $file = self::file($feed);
        return is_readable($file) && (time() - (int) filemtime($file)) < self::MAX_AGE;
    }

    /** Compiled list of a feed (cached per request) or null. */
    private static function load($feed) {
        static $cache = [];
        if (array_key_exists($feed, $cache)) return $cache[$feed];
        $cache[$feed] = null;
        if (!self::fresh($feed)) return null;
        $bin = file_get_contents(self::file($feed)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local binary file
        if (!is_string($bin) || strlen($bin) < 12 || substr($bin, 0, 4) !== self::MAGIC) return null;
        $n = unpack('Nc4/Nc6', substr($bin, 4, 8));
        if (strlen($bin) !== 12 + $n['c4'] * 8 + $n['c6'] * 32) return null;
        $cache[$feed] = ['bin' => $bin, 'c4' => $n['c4'], 'c6' => $n['c6']];
        return $cache[$feed];
    }

    /** Whether an IP lies in one of the ranges of a feed (binary search). */
    public static function contains($feed, $ip) {
        $list = self::load($feed);
        $packed = filter_var($ip, FILTER_VALIDATE_IP) ? inet_pton($ip) : false;
        if ($list === null || $packed === false) return false;
        $v4 = strlen($packed) === 4;
        $size = $v4 ? 4 : 16;
        $count = $v4 ? $list['c4'] : $list['c6'];
        $base = 12 + ($v4 ? 0 : $list['c4'] * 8);
        $lo = 0;
        $hi = $count - 1;
        $found = -1;
        // Last range whose start is <= the address
        while ($lo <= $hi) {
            $mid = ($lo + $hi) >> 1;
            if (strcmp(substr($list['bin'], $base + $mid * 2 * $size, $size), $packed) <= 0) {
                $found = $mid;
                $lo = $mid + 1;
            } else {
                $hi = $mid - 1;
            }
        }
        if ($found < 0) return false;
        return strcmp($packed, substr($list['bin'], $base + $found * 2 * $size + $size, $size)) <= 0;
    }

    /**
     * Feed that blocks this request, or '' when none does.
     *
     * @param bool $login_context login, XML-RPC or comment request
     */
    public static function match($ip, $login_context, $ops = null) {
        if ($ops === null) $ops = tegatai_get_setting('tegatai_options', []);
        foreach (array_keys(self::FEEDS) as $feed) {
            $mode = self::mode($feed, $ops);
            if ($mode === 'off' || ($mode === 'login' && !$login_context)) continue;
            if (self::contains($feed, $ip)) return $feed;
        }
        return '';
    }

    /** Status of all feeds for the admin card and WP-CLI. */
    public static function info() {
        $all = get_option(self::OPTION, []);
        if (!is_array($all)) $all = [];
        $ops = tegatai_get_setting('tegatai_options', []);
        $out = [];
        foreach (self::FEEDS as $feed => $def) {
            $st = is_array($all[$feed] ?? null) ? $all[$feed] : [];
            $out[$feed] = [
                'label'   => $def['label'],
                'mode'    => self::mode($feed, $ops),
                'fresh'   => self::fresh($feed),
                'entries' => (int) ($st['entries'] ?? 0),
                'updated' => (int) ($st['updated'] ?? 0),
                'ok'      => !empty($st['ok']),
                'time'    => (int) ($st['time'] ?? 0),
                'error'   => (string) ($st['error'] ?? ''),
            ];
        }
        return $out;
    }
}

Tegatai_Threat_Feeds::init();

if (defined('WP_CLI') && WP_CLI) {
    /**
     * Downloads the threat feeds that are switched on (also when the feature is off: for testing).
     */
    WP_CLI::add_command('tegatai feeds-update', function () {
        foreach (Tegatai_Threat_Feeds::update_all(true) as $feed => $ok) {
            $i = Tegatai_Threat_Feeds::info()[$feed];
            if ($ok) WP_CLI::log(sprintf('OK    %-10s %d entries', $feed, $i['entries']));
            else WP_CLI::warning(sprintf('%s: %s', $feed, $i['error']));
        }
    });

    /**
     * Shows which threat feeds contain an IP.
     *
     * <ip>
     * : IPv4 or IPv6 address
     */
    WP_CLI::add_command('tegatai feeds-check', function ($args) {
        $ip = (string) ($args[0] ?? '');
        if (!filter_var($ip, FILTER_VALIDATE_IP)) WP_CLI::error('Not a valid IP address.');
        foreach (Tegatai_Threat_Feeds::info() as $feed => $i) {
            $hit = Tegatai_Threat_Feeds::contains($feed, $ip);
            WP_CLI::log(sprintf('%-10s %-6s mode=%s%s', $feed, $hit ? 'LISTED' : '-', $i['mode'], $i['fresh'] ? '' : ' (no current list)'));
        }
    });
}
