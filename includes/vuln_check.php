<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Known vulnerabilities of the installed plugins, themes and WordPress core, looked up in the
 * WPVulnerability database (www.wpvulnerability.net). Opt-in (Scanner tab): only the slugs of
 * plugins and themes hosted on WordPress.org are sent, the installed versions are compared
 * locally; for core the WordPress version is sent. Private plugins and themes (not known to
 * WordPress.org, or with their own "Update URI") are never sent and listed as not checkable.
 *
 * Runs once a day with the maintenance job, or with the button on the Scanner tab and
 * "wp tegatai vuln-check". Answers are cached for 12 hours per slug and version. New findings
 * are logged and added to the timeline; the result is shown on the Scanner tab and reported
 * to the Hive peers as a warning.
 */
class Tegatai_Vuln_Check {
    const API      = 'https://www.wpvulnerability.net/';
    const OPTION   = 'tegatai_vuln_results';
    const BUDGET   = 60; // seconds per run, so a slow API cannot stall the cron run
    const CACHE    = 12 * HOUR_IN_SECONDS;

    // Operators accepted by version_compare(); anything else would throw a ValueError on PHP 8.
    const VERSION_OPS = ['<', 'lt', '<=', 'le', '>', 'gt', '>=', 'ge', '==', '=', 'eq', '!=', '<>', 'ne'];

    public static function init() {
        add_action('admin_post_tegatai_vuln_check', [__CLASS__, 'handle_check']);
    }

    public static function enabled() {
        $ops = tegatai_get_setting('tegatai_options', []);
        return is_array($ops) && !empty($ops['enable_vuln_check']);
    }

    /** Daily job (only when switched on). */
    public static function cron() {
        if (self::enabled()) self::check();
    }

    public static function handle_check() {
        if (!current_user_can('manage_options')) wp_die('Access Denied', 403);
        check_admin_referer('tegatai_vuln_check');
        if (self::enabled()) self::check(true);
        wp_safe_redirect(admin_url('admin.php?page=tegatai-Secure&tab=scanner&msg=vuln_checked'));
        exit;
    }

    /** Last stored result: ['time' => int, 'checked' => int, 'failed' => int, 'items' => list]. */
    public static function results() {
        $r = get_option(self::OPTION, []);
        if (!is_array($r)) $r = [];
        return array_merge(['time' => 0, 'checked' => 0, 'failed' => 0, 'items' => [], 'skipped' => [], 'sent' => [], 'failed_list' => []], $r);
    }

    /**
     * Checks core, all installed plugins and themes.
     *
     * @param bool $fresh ignore the 12 hour cache (manual check)
     */
    public static function check($fresh = false) {
        if (!function_exists('get_plugins')) require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $targets = [];
        // Development versions (7.3-alpha-66008, 7.3-RC1) are looked up by their release number
        $wp_version = preg_replace('/-.*$/', '', (string) get_bloginfo('version'));
        $targets[] = ['type' => 'core', 'slug' => 'wordpress', 'name' => 'WordPress', 'version' => $wp_version];
        $hosted = self::wporg_hosted();
        $skipped = [];
        foreach (get_plugins() as $file => $data) {
            $slug = dirname($file);
            if ($slug === '.' || $slug === 'tegatai-secure') continue;
            $name = (string) ($data['Name'] ?? $slug);
            // Only plugins hosted on WordPress.org: private slugs never leave the site
            if (!isset($hosted['plugin'][$file]) || self::own_update_uri((string) ($data['UpdateURI'] ?? ''))) {
                $skipped[] = ['type' => 'plugin', 'name' => self::plain($name)];
                continue;
            }
            $targets[] = ['type' => 'plugin', 'slug' => (string) $hosted['plugin'][$file], 'name' => $name, 'version' => (string) ($data['Version'] ?? '')];
        }
        foreach (wp_get_themes() as $slug => $theme) {
            $name = (string) $theme->get('Name');
            if (!isset($hosted['theme'][$slug]) || self::own_update_uri((string) $theme->get('UpdateURI'))) {
                $skipped[] = ['type' => 'theme', 'name' => self::plain($name)];
                continue;
            }
            $targets[] = ['type' => 'theme', 'slug' => (string) $slug, 'name' => $name, 'version' => (string) $theme->get('Version')];
        }

        $start = microtime(true);
        $items = [];
        $checked = 0;
        $failed = 0;
        $sent = [];        // what was looked up (type, slug as sent, name)
        $failed_list = []; // lookups without an answer, with the reason
        foreach ($targets as $t) {
            if ($t['version'] === '' || !preg_match('/^[a-z0-9._-]+$/i', $t['slug'])) continue;
            $entry = ['type' => $t['type'], 'slug' => $t['type'] === 'core' ? $t['version'] : $t['slug'], 'name' => self::plain($t['name'])];
            if ((microtime(true) - $start) > self::BUDGET) {
                $failed++;
                $failed_list[] = $entry + ['reason' => 'time budget'];
                continue;
            }
            $sent[] = $entry;
            $error = '';
            $vulns = self::lookup($t, $fresh, $error);
            if ($vulns === null) {
                $failed++;
                $failed_list[] = $entry + ['reason' => $error];
                continue;
            }
            $checked++;
            foreach ($vulns as $v) {
                if (!self::version_is_affected($t['version'], $v)) continue;
                $items[] = self::item($t, $v);
            }
        }

        $old = self::results();
        $known = [];
        foreach ($old['items'] as $i) $known[$i['key']] = true;
        $new = array_filter($items, static function ($i) use ($known) { return !isset($known[$i['key']]); });
        foreach ($new as $i) {
            $msg = sprintf('Known vulnerability in %s %s %s: %s', $i['type'], $i['name'], $i['version'], $i['title']);
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('SEC-WARN', $msg);
            if (class_exists('Tegatai_Timeline')) Tegatai_Timeline::add('plugins', $msg);
        }

        $result = ['time' => time(), 'checked' => $checked, 'failed' => $failed, 'items' => $items, 'skipped' => $skipped, 'sent' => $sent, 'failed_list' => $failed_list];
        update_option(self::OPTION, $result, false);
        return $result;
    }

    /**
     * Plugins and themes that WordPress.org knows, taken from the update check WordPress itself
     * runs (update_plugins / update_themes): plugin file => slug, theme stylesheet => true.
     * Entries added by other update servers (Update URI) are not counted. When WordPress has not
     * checked yet, its update check is run once; without a result nothing counts as hosted.
     *
     * @return array{plugin: array<string,string>, theme: array<string,bool>}
     */
    public static function wporg_hosted() {
        $out = ['plugin' => [], 'theme' => []];
        $plugins = get_site_transient('update_plugins');
        if ((!is_object($plugins) || empty($plugins->checked)) && function_exists('wp_update_plugins')) {
            wp_update_plugins();
            $plugins = get_site_transient('update_plugins');
        }
        if (is_object($plugins)) {
            foreach (['response', 'no_update'] as $list) {
                foreach ((array) ($plugins->$list ?? []) as $file => $info) {
                    $info = (object) $info;
                    $id = (string) ($info->id ?? '');
                    // wordpress.org entries carry the id "w.org/plugins/<slug>"
                    if (strpos($id, 'w.org/plugins/') === 0 && !empty($info->slug)) $out['plugin'][(string) $file] = (string) $info->slug;
                }
            }
        }
        $themes = get_site_transient('update_themes');
        if ((!is_object($themes) || empty($themes->checked)) && function_exists('wp_update_themes')) {
            wp_update_themes();
            $themes = get_site_transient('update_themes');
        }
        if (is_object($themes)) {
            foreach (['response', 'no_update'] as $list) {
                foreach ((array) ($themes->$list ?? []) as $stylesheet => $info) {
                    $url = (string) (((array) $info)['url'] ?? '');
                    if (preg_match('#^https?://wordpress\.org/themes/#', $url)) $out['theme'][(string) $stylesheet] = true;
                }
            }
        }
        return $out;
    }

    // An "Update URI" that points anywhere but WordPress.org marks a private plugin or theme.
    public static function own_update_uri($uri) {
        $uri = trim($uri);
        if ($uri === '') return false;
        $host = strtolower((string) wp_parse_url($uri, PHP_URL_HOST));
        return !in_array($host, ['wordpress.org', 'w.org'], true) && !preg_match('#^(https?://)?(wordpress\.org|w\.org)/#i', $uri);
    }

    /** Vulnerability entries of a plugin, theme or core version, or null on a network / API error. */
    private static function lookup(array $t, $fresh, &$error = '') {
        $path = $t['type'] === 'core' ? 'core/' . rawurlencode($t['version']) : $t['type'] . '/' . rawurlencode($t['slug']);
        $key = 'tegatai_vuln_' . md5($path . '|' . $t['version']);
        if (!$fresh) {
            $cached = get_transient($key);
            if (is_array($cached)) return $cached;
        }
        $res = wp_remote_get(self::API . $path . '/', ['timeout' => 8, 'redirection' => 2, 'limit_response_size' => 4194304]);
        if (is_wp_error($res)) {
            $error = self::plain($res->get_error_message());
            return null;
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        // 404: the database has no entry for this version (e.g. a WordPress version not released yet)
        if ($code === 404) {
            set_transient($key, [], self::CACHE);
            return [];
        }
        if ($code !== 200) {
            $error = 'HTTP ' . $code;
            return null;
        }
        $body = json_decode((string) wp_remote_retrieve_body($res), true);
        if (!is_array($body)) {
            $error = 'invalid answer';
            return null;
        }
        // error = 1 with no data: the slug is not in the database (e.g. a private plugin)
        $list = (is_array($body['data'] ?? null) && is_array($body['data']['vulnerability'] ?? null)) ? $body['data']['vulnerability'] : [];
        $list = array_values(array_filter($list, 'is_array'));
        set_transient($key, $list, self::CACHE);
        return $list;
    }

    /** Display record of a finding (only plain values, escaped on output). */
    private static function item(array $t, array $v) {
        $op = is_array($v['operator'] ?? null) ? $v['operator'] : [];
        $range = '';
        if (!empty($op['max_version']) && is_scalar($op['max_version'])) {
            $range = (in_array($op['max_operator'] ?? '', ['lt', '<'], true) ? '< ' : '≤ ') . $op['max_version'];
        }
        $unfixed = isset($op['unfixed']) && (string) $op['unfixed'] === '1';
        $fixed = (!$unfixed && in_array($op['max_operator'] ?? '', ['lt', '<'], true) && !empty($op['max_version'])) ? (string) $op['max_version'] : '';

        // impact may be an object or a list holding one object
        $impact = $v['impact'] ?? [];
        if (is_array($impact) && isset($impact[0]) && is_array($impact[0])) $impact = $impact[0];
        $cvss = is_array($impact['cvss'] ?? null) ? $impact['cvss'] : [];
        $score = is_numeric($cvss['score'] ?? null) ? round((float) $cvss['score'], 1) : null;
        $sev = strtolower(substr((string) ($cvss['severity'] ?? ''), 0, 1));
        $severity = ['c' => 'critical', 'h' => 'high', 'm' => 'medium', 'l' => 'low', 'n' => 'none'][$sev] ?? '';
        if ($severity === '' && $score !== null) {
            $severity = $score >= 9 ? 'critical' : ($score >= 7 ? 'high' : ($score >= 4 ? 'medium' : 'low'));
        }

        $link = '';
        $cve = '';
        foreach ((array) ($v['source'] ?? []) as $src) {
            if (!is_array($src)) continue;
            $id = (string) ($src['id'] ?? '');
            if ($cve === '' && preg_match('/^CVE-\d{4}-\d+$/', $id)) $cve = $id;
            if ($link === '' && !empty($src['link']) && wp_http_validate_url((string) $src['link'])) $link = (string) $src['link'];
        }

        // Plain text, escaped on output (sanitize_text_field() would mangle titles like "<= 5.1")
        $title = self::plain((string) ($v['name'] ?? ($v['title'] ?? '')));
        return [
            'key'      => md5($t['type'] . '|' . $t['slug'] . '|' . $t['version'] . '|' . (string) ($v['uuid'] ?? $title)),
            'type'     => $t['type'],
            'slug'     => $t['slug'],
            'name'     => self::plain($t['name']),
            'version'  => $t['version'],
            'title'    => $title !== '' ? $title : 'Unnamed vulnerability',
            'range'    => self::plain($range),
            'fixed'    => self::plain($fixed),
            'unfixed'  => $unfixed,
            'severity' => $severity,
            'score'    => $score,
            'cve'      => $cve,
            'link'     => esc_url_raw($link),
        ];
    }

    // One line of plain text without control characters, at most 300 characters.
    private static function plain($s) {
        $s = trim(preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string) $s));
        return function_exists('mb_substr') ? mb_substr($s, 0, 300) : substr($s, 0, 300);
    }

    /**
     * Defensive parsing of a WPVulnerability entry. Only reports true when the affected range
     * can be determined; unknown formats are treated as "not vulnerable" instead of flagging
     * every plugin that ever had an advisory.
     */
    public static function version_is_affected($installed, $vuln) {
        if (!is_array($vuln)) return false;
        $op = $vuln['operator'] ?? null;

        // Range object: {min_version, min_operator, max_version, max_operator, unfixed}
        if (is_array($op)) {
            $has_bound = false;
            foreach (['min', 'max'] as $side) {
                $ver = $op[$side . '_version'] ?? null;
                $cmp = $op[$side . '_operator'] ?? null;
                if ($ver === null || $ver === '') continue;
                if (!is_string($cmp) || !in_array($cmp, self::VERSION_OPS, true)) return false;
                if (!version_compare($installed, (string) $ver, $cmp)) return false;
                $has_bound = true;
            }
            if ($has_bound) return true;
            // No version bounds at all: only an explicit "unfixed" marker counts
            return !empty($op['unfixed']) && (string) $op['unfixed'] === '1';
        }

        // Flat format: operator + version
        if (is_string($op) && isset($vuln['version']) && is_scalar($vuln['version'])) {
            if (!in_array($op, self::VERSION_OPS, true)) return false;
            return version_compare($installed, (string) $vuln['version'], $op);
        }

        if (!empty($vuln['fixed_in']) && is_scalar($vuln['fixed_in'])) {
            return version_compare($installed, (string) $vuln['fixed_in'], '<');
        }

        return false;
    }
}

Tegatai_Vuln_Check::init();

if (defined('WP_CLI') && WP_CLI) {
    /**
     * Looks up known vulnerabilities of core, plugins and themes in WPVulnerability (sends the
     * slugs of plugins and themes hosted on WordPress.org and the WordPress version, also when
     * the daily check is switched off).
     */
    WP_CLI::add_command('tegatai vuln-check', function () {
        $r = Tegatai_Vuln_Check::check(true);
        $labels = ['core' => 'WordPress', 'plugin' => 'Plugin', 'theme' => 'Theme'];
        WP_CLI::log('Sent to wpvulnerability.net (' . count($r['sent']) . '):');
        foreach ($r['sent'] as $s) {
            WP_CLI::log(sprintf('  %-9s %-40s %s', $labels[$s['type']] ?? $s['type'], $s['slug'], $s['name']));
        }
        foreach ($r['failed_list'] as $f) {
            WP_CLI::warning(sprintf('Not answered: %s %s (%s)', $labels[$f['type']] ?? $f['type'], $f['slug'], $f['reason'] !== '' ? $f['reason'] : 'unknown error'));
        }
        foreach ($r['items'] as $i) {
            WP_CLI::log(sprintf('%-8s %-9s %s %s – %s%s', strtoupper($i['severity'] ?: '?'), $i['type'], $i['name'], $i['version'], $i['title'], $i['fixed'] !== '' ? ' (fixed in ' . $i['fixed'] . ')' : ($i['unfixed'] ? ' (no fix yet)' : '')));
        }
        if ($r['skipped']) WP_CLI::log('Not checked (not on WordPress.org, never sent): ' . implode(', ', array_column($r['skipped'], 'name')));
        if ($r['failed']) WP_CLI::warning($r['failed'] . ' item(s) could not be checked, see above.');
        if ($r['items']) WP_CLI::error(count($r['items']) . ' known vulnerabilit' . (count($r['items']) === 1 ? 'y' : 'ies') . ' found.');
        WP_CLI::success($r['checked'] . ' item(s) checked, no known vulnerabilities.');
    });
}
