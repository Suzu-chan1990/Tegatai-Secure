<?php
if (!defined('ABSPATH')) { exit; }

/**
 * Read-only check of the installed plugins against the official checksums of WordPress.org
 * (downloads.wordpress.org/plugin-checksums/<slug>/<version>.json). Only plugins hosted on
 * WordPress.org can be checked; others are listed as "not checkable" and never sent (the list
 * of hosted plugins comes from the WordPress update check, see Tegatai_Vuln_Check::wporg_hosted();
 * plugins with their own "Update URI" are skipped too). Tegatai never changes plugin files;
 * a damaged plugin is repaired by reinstalling it.
 */
class Tegatai_Plugin_Integrity {
    const MAX_EXTRA = 100; // extra files listed per plugin

    /**
     * @return array{plugins: array<int, array<string,mixed>>, checked:int, issues:int, unverifiable:int}
     */
    public static function check(): array {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        // No set_time_limit(): within a web request the check stops a few seconds before the
        // PHP time limit and lists the rest as "not checked"; the checksums already fetched are
        // cached, so the next run gets further. WP-CLI has no time limit.
        $limit = (int) ini_get('max_execution_time');
        $deadline = $limit > 0 ? microtime(true) + max(10, $limit - 10) : 0;

        $out = ['plugins' => [], 'checked' => 0, 'issues' => 0, 'unverifiable' => 0, 'skipped' => 0];
        $hosted = class_exists('Tegatai_Vuln_Check') ? Tegatai_Vuln_Check::wporg_hosted()['plugin'] : [];
        foreach (get_plugins() as $file => $data) {
            $slug = dirname($file);
            $version = (string) ($data['Version'] ?? '');
            $row = ['file' => $file, 'name' => (string) ($data['Name'] ?? $file), 'version' => $version, 'status' => '', 'modified' => [], 'missing' => [], 'extra' => []];

            if ($deadline && microtime(true) > $deadline) {
                $row['status'] = 'skipped';
                $out['skipped']++;
                $out['plugins'][] = $row;
                continue;
            }

            // Private plugins (unknown to WordPress.org or with their own Update URI): never sent
            $private = !isset($hosted[$file]) || (class_exists('Tegatai_Vuln_Check') && Tegatai_Vuln_Check::own_update_uri((string) ($data['UpdateURI'] ?? '')));
            if ($slug === '.' || $version === '' || $private) {
                $row['status'] = 'unverifiable';
                $out['unverifiable']++;
                $out['plugins'][] = $row;
                continue;
            }

            $sums = self::checksums((string) $hosted[$file], $version);
            if ($sums === null) {
                $row['status'] = 'unverifiable';
                $out['unverifiable']++;
                $out['plugins'][] = $row;
                continue;
            }

            $dir = trailingslashit(WP_PLUGIN_DIR) . $slug . '/';
            $seen = [];
            foreach ($sums as $rel => $hashes) {
                $seen[$rel] = true;
                $abs = $dir . $rel;
                if (!is_file($abs)) { $row['missing'][] = $rel; continue; }
                if (!is_readable($abs)) continue;
                if (!self::matches($abs, $hashes)) $row['modified'][] = $rel;
            }

            if (is_dir($dir)) {
                $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
                foreach ($it as $f) {
                    if (!$f->isFile()) continue;
                    $rel = ltrim(str_replace('\\', '/', substr($f->getPathname(), strlen($dir))), '/');
                    if (isset($seen[$rel])) continue;
                    $row['extra'][] = $rel;
                    if (count($row['extra']) >= self::MAX_EXTRA) break;
                }
            }

            // Modified or extra PHP files are the dangerous case; missing files and extra
            // non-PHP files (caches, logs) are shown, but count as a notice only.
            $php_extra = array_filter($row['extra'], static function ($p) { return preg_match('/\.(php\d?|phtml|phar)$/i', $p); });
            $row['status'] = ($row['modified'] || $php_extra) ? 'issues' : (($row['missing'] || $row['extra']) ? 'notice' : 'clean');
            $out['checked']++;
            if ($row['status'] === 'issues') $out['issues']++;
            $out['plugins'][] = $row;
        }

        update_option('tegatai_plugin_integrity_last', ['time' => time(), 'checked' => $out['checked'], 'issues' => $out['issues']], false);
        if ($out['issues'] && class_exists('Tegatai_Timeline')) {
            $names = [];
            foreach ($out['plugins'] as $p) {
                if ($p['status'] === 'issues') $names[] = $p['name'];
            }
            Tegatai_Timeline::add('plugins', 'Plugin integrity issues: ' . implode(', ', $names));
        }
        return $out;
    }

    /**
     * File => list of accepted hashes (['sha256' => [...], 'md5' => [...]]) or null when
     * WordPress.org has no checksums for this slug/version (not hosted there, or unknown version).
     */
    private static function checksums($slug, $version) {
        if (!preg_match('/^[a-z0-9._-]+$/i', $slug) || !preg_match('/^[0-9a-z.+_-]+$/i', $version)) return null;
        $key = 'tegatai_plugin_sums_' . md5($slug . '|' . $version);
        $cached = get_transient($key);
        if (is_array($cached)) return $cached['files'] ?? null;

        $url = 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode($slug) . '/' . rawurlencode($version) . '.json';
        $res = wp_remote_get($url, ['timeout' => 15, 'redirection' => 2]);
        if (is_wp_error($res)) return null; // network problem: not cached, the next run tries again
        $code = (int) wp_remote_retrieve_response_code($res);
        $files = null;
        if ($code === 200) {
            $json = json_decode((string) wp_remote_retrieve_body($res), true);
            if (is_array($json) && isset($json['files']) && is_array($json['files'])) {
                $files = [];
                foreach ($json['files'] as $rel => $h) {
                    if (!is_string($rel) || !is_array($h) || strpos($rel, '..') !== false) continue;
                    $files[$rel] = [
                        'sha256' => array_map('strtolower', array_filter((array) ($h['sha256'] ?? []), 'is_string')),
                        'md5'    => array_map('strtolower', array_filter((array) ($h['md5'] ?? []), 'is_string')),
                    ];
                }
            }
        } elseif ($code !== 404) {
            return null; // temporary error: do not cache
        }
        // Checksums of a released version never change; "not hosted" is cached shorter.
        set_transient($key, ['files' => $files], $files === null ? DAY_IN_SECONDS : WEEK_IN_SECONDS);
        return $files;
    }

    private static function matches($abs, array $hashes) {
        if (!empty($hashes['sha256'])) {
            $h = hash_file('sha256', $abs);
            return is_string($h) && in_array(strtolower($h), $hashes['sha256'], true);
        }
        if (!empty($hashes['md5'])) {
            $h = md5_file($abs);
            return is_string($h) && in_array(strtolower($h), $hashes['md5'], true);
        }
        return true; // no hash given for this file
    }
}

if (defined('WP_CLI') && WP_CLI) {
    /**
     * Checks the installed plugins against the official checksums of WordPress.org.
     */
    WP_CLI::add_command('tegatai plugin-integrity', function () {
        $r = Tegatai_Plugin_Integrity::check();
        foreach ($r['plugins'] as $p) {
            $label = ['clean' => 'OK     ', 'notice' => 'NOTICE ', 'issues' => 'CHANGED', 'unverifiable' => 'SKIP   '][$p['status']] ?? $p['status'];
            WP_CLI::log($label . ' ' . $p['name'] . ' ' . $p['version']);
            foreach ($p['modified'] as $f) WP_CLI::log('        modified: ' . $f);
            foreach ($p['missing'] as $f) WP_CLI::log('        missing:  ' . $f);
            foreach ($p['extra'] as $f) WP_CLI::log('        extra:    ' . $f);
        }
        if ($r['issues']) WP_CLI::error($r['issues'] . ' plugin(s) with changed or extra PHP files.');
        WP_CLI::success(sprintf('%d plugin(s) checked, %d not checkable (not on WordPress.org).', $r['checked'], $r['unverifiable']));
    });
}
