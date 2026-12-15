<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Site Health test: does the web server offer post-quantum TLS (hybrid key exchange
 * X25519MLKEM768)? With it, recorded HTTPS traffic (logins, cookies, Hive messages) cannot be
 * decrypted later by a quantum computer. This is a server setting (nginx/Apache with OpenSSL 3.5
 * or newer), not something a plugin can switch on; the test only reports it.
 *
 * How it is checked:
 *  1. The current admin request: some servers pass the negotiated group (e.g. nginx
 *     "fastcgi_param SSL_CURVE $ssl_curve;"). If it names ML-KEM, the answer is clear.
 *  2. Otherwise a loopback request to the home page that offers only X25519MLKEM768. This needs
 *     cURL with OpenSSL 3.5+ on the PHP side as well; if PHP's own TLS library cannot offer the
 *     group, the result is "cannot be checked from here".
 */
class Tegatai_Site_Health {
    const TRANSIENT = 'tegatai_pq_tls_check';

    public static function init() {
        add_filter('site_status_tests', [__CLASS__, 'register']);
    }

    public static function register($tests) {
        $tests['direct']['tegatai_pq_tls'] = [
            'label' => __('Post-quantum TLS', 'tegatai-secure'),
            'test'  => [__CLASS__, 'test'],
        ];
        return $tests;
    }

    /** 'yes', 'no' or 'unknown' plus a short technical note. */
    public static function check() {
        $cached = get_transient(self::TRANSIENT);
        if (is_array($cached) && isset($cached['result'])) return $cached;

        $out = ['result' => 'unknown', 'note' => ''];
        foreach (['SSL_CURVE', 'SSL_GROUP', 'SSL_KEY_EXCHANGE'] as $var) {
            $v = isset($_SERVER[$var]) ? sanitize_text_field(wp_unslash($_SERVER[$var])) : '';
            if ($v !== '') {
                $out = stripos($v, 'MLKEM') !== false
                    ? ['result' => 'yes', 'note' => $var . ': ' . $v]
                    : ['result' => 'no', 'note' => $var . ': ' . $v];
                break;
            }
        }

        if ($out['result'] === 'unknown') {
            $url = home_url('/');
            if (strpos($url, 'https://') !== 0) {
                $out = ['result' => 'unknown', 'note' => 'site does not use HTTPS'];
            } elseif (!defined('CURLOPT_SSL_EC_CURVES') || !function_exists('curl_version')) {
                $out = ['result' => 'unknown', 'note' => 'PHP cURL cannot select TLS groups'];
            } else {
                $args = ['timeout' => 10, 'redirection' => 0, 'sslverify' => true];
                $plain = wp_remote_head($url, $args);
                if (is_wp_error($plain)) {
                    $out = ['result' => 'unknown', 'note' => 'loopback request failed: ' . $plain->get_error_message()];
                } else {
                    $hook = static function ($handle) {
                        // Offer only the hybrid post-quantum group for this one request
                        curl_setopt($handle, CURLOPT_SSL_EC_CURVES, 'X25519MLKEM768'); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- adjusts the handle of the WordPress HTTP API request
                    };
                    add_action('http_api_curl', $hook);
                    $pq = wp_remote_head($url, $args);
                    remove_action('http_api_curl', $hook);
                    if (!is_wp_error($pq)) {
                        $out = ['result' => 'yes', 'note' => 'handshake with X25519MLKEM768 succeeded'];
                    } else {
                        $msg = $pq->get_error_message();
                        // cURL error 59 (or "curves"/"groups" in the text): PHP's TLS library cannot offer the group
                        if (preg_match('/cURL error 59\b/i', $msg) || preg_match('/(curves|groups) list/i', $msg)) {
                            $ssl = curl_version();
                            $out = ['result' => 'unknown', 'note' => 'PHP TLS library (' . ($ssl['ssl_version'] ?? '?') . ') cannot offer ML-KEM'];
                        } else {
                            $out = ['result' => 'no', 'note' => $msg];
                        }
                    }
                }
            }
        }
        set_transient(self::TRANSIENT, $out, 12 * HOUR_IN_SECONDS);
        return $out;
    }

    public static function test() {
        $r = self::check();
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        $manual = 'openssl s_client -groups X25519MLKEM768 -connect ' . $host . ':443 </dev/null';
        $base = [
            'label'       => __('Post-quantum TLS', 'tegatai-secure'),
            'badge'       => ['label' => __('Security', 'tegatai-secure'), 'color' => 'blue'],
            'test'        => 'tegatai_pq_tls',
            'actions'     => '',
        ];
        if ($r['result'] === 'yes') {
            return array_merge($base, [
                'status'      => 'good',
                'label'       => __('The server offers post-quantum TLS (X25519MLKEM768)', 'tegatai-secure'),
                'description' => '<p>' . esc_html__('HTTPS connections use a hybrid key exchange with ML-KEM. Recorded traffic cannot be decrypted later with a quantum computer.', 'tegatai-secure') . '</p>',
            ]);
        }
        if ($r['result'] === 'no') {
            return array_merge($base, [
                'status'      => 'recommended',
                'label'       => __('The server does not offer post-quantum TLS yet', 'tegatai-secure'),
                'description' => '<p>' . esc_html__('HTTPS connections use only classical key exchange. Traffic recorded today could be decrypted by a future quantum computer ("harvest now, decrypt later"). Post-quantum key exchange (X25519MLKEM768) needs OpenSSL 3.5 or newer on the web server; current Chrome, Firefox and Safari already support it. It is a server setting, ask your host or add it to the TLS configuration, e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;', 'tegatai-secure') . '</p><p><small>' . esc_html($r['note']) . '</small></p>',
            ]);
        }
        return array_merge($base, [
            'status'      => 'recommended',
            'label'       => __('Post-quantum TLS could not be checked from here', 'tegatai-secure'),
            'description' => '<p>' . esc_html__('Tegatai could not find out whether the web server offers post-quantum key exchange (X25519MLKEM768). Check it from a computer with OpenSSL 3.5 or newer:', 'tegatai-secure') . '</p><p><code>' . esc_html($manual) . '</code></p><p><small>' . esc_html($r['note']) . '</small></p>',
        ]);
    }
}
Tegatai_Site_Health::init();
