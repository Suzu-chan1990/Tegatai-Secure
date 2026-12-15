<?php
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception messages are caught by the callers and never printed unescaped
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Post-quantum building blocks (Tegatai 2.3.0).
 *
 * Wraps the bundled library paragonie/pqcrypto_compat (lib/pqcrypto-compat, ISC license):
 *   X-Wing      hybrid KEM (X25519 + ML-KEM-768) for backups (TGB5) and Hive v3 payloads
 *   ML-DSA-65   signatures (FIPS 204), used together with Ed25519 in Hive v3
 * All keys Tegatai stores are 32-byte seeds; public keys are derived from them.
 *
 * The library is pure PHP and has not been independently audited. Both uses are hybrid:
 * X-Wing contains X25519 and Hive v3 checks Ed25519 next to ML-DSA-65, so the classical
 * protection stays in place even if the post-quantum part had a flaw.
 *
 * The library is only loaded when a post-quantum feature is used. Its classes are loaded
 * by a narrow autoloader for the ParagonIE\PQCrypto namespace; if another plugin already
 * provides that namespace, its copy is used.
 */
class Tegatai_PQ {
    const SEED_BYTES       = 32;
    const XWING_PK_BYTES   = 1216;
    const XWING_CT_BYTES   = 1120;
    const MLDSA_VK_BYTES   = 1952;
    const MLDSA_SIG_BYTES  = 3309;

    private static $loaded = null;
    private static $reason = '';
    private static $source = '';

    /** True when PHP and the library can run the post-quantum code on this server. */
    public static function available() {
        if (self::$loaded !== null) return self::$loaded;
        self::$loaded = false;
        if (PHP_INT_SIZE !== 8) {
            self::$reason = __('64-bit PHP is required.', 'tegatai-secure');
            return false;
        }
        if (!function_exists('sodium_crypto_scalarmult') || !function_exists('sodium_crypto_scalarmult_base')) {
            self::$reason = __('The PHP sodium extension is missing.', 'tegatai-secure');
            return false;
        }
        self::$source = class_exists('ParagonIE\\PQCrypto\\Compat', false) ? 'loaded by another plugin' : 'lib/pqcrypto-compat';
        if (!class_exists('ParagonIE\\PQCrypto\\Compat', false)) {
            $base = TEGATAI_PATH . 'lib/pqcrypto-compat/src/';
            if (!is_readable($base . 'Compat.php')) {
                self::$reason = __('The bundled library lib/pqcrypto-compat is missing.', 'tegatai-secure');
                return false;
            }
            spl_autoload_register(static function ($class) use ($base) {
                $prefix = 'ParagonIE\\PQCrypto\\';
                if (strncmp($class, $prefix, strlen($prefix)) !== 0) return;
                $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
                // Class names only consist of letters, digits and namespace separators
                if (!preg_match('#^[A-Za-z0-9_/]+$#', $rel)) return;
                $file = $base . $rel . '.php';
                if (is_readable($file)) require_once $file;
            });
        }
        self::$loaded = class_exists('ParagonIE\\PQCrypto\\Compat');
        if (!self::$loaded) self::$reason = __('The post-quantum library could not be loaded.', 'tegatai-secure');
        return self::$loaded;
    }

    /** Why available() is false ('' when it is true). */
    public static function reason() {
        self::available();
        return self::$reason;
    }

    private static function need() {
        if (!self::available()) throw new RuntimeException(esc_html(self::$reason));
    }

    private static function check_seed($seed) {
        if (!is_string($seed) || strlen($seed) !== self::SEED_BYTES) throw new RuntimeException('A post-quantum seed must be 32 bytes.');
    }

    // --- X-Wing (X25519 + ML-KEM-768) ---

    /** X-Wing public (encapsulation) key, 1216 bytes, from a 32-byte seed. */
    public static function xwing_public($seed) {
        self::need();
        self::check_seed($seed);
        $pair = \ParagonIE\PQCrypto\Compat::xwing_seed_keypair($seed);
        return $pair[1]->bytes();
    }

    /**
     * Fresh shared key for the holder of $public_key.
     *
     * @return array{key:string,ct:string} 32-byte shared key and the 1120-byte ciphertext
     */
    public static function xwing_encaps($public_key) {
        self::need();
        if (!is_string($public_key) || strlen($public_key) !== self::XWING_PK_BYTES) throw new RuntimeException('Invalid X-Wing public key.');
        $r = \ParagonIE\PQCrypto\Compat::xwing_encaps($public_key);
        return ['key' => $r['sharedKey'], 'ct' => $r['ciphertext']];
    }

    /**
     * Shared key from a ciphertext. A damaged ciphertext gives a different (random-looking) key,
     * never an error ("implicit rejection"); the authenticated encryption that uses the key fails then.
     */
    public static function xwing_decaps($seed, $ct) {
        self::need();
        self::check_seed($seed);
        if (!is_string($ct) || strlen($ct) !== self::XWING_CT_BYTES) throw new RuntimeException('Invalid X-Wing ciphertext.');
        return \ParagonIE\PQCrypto\Compat::xwing_decaps($seed, $ct);
    }

    // --- ML-DSA-65 ---

    /** ML-DSA-65 verification key, 1952 bytes, from a 32-byte seed. */
    public static function mldsa_public($seed) {
        self::need();
        self::check_seed($seed);
        $pair = \ParagonIE\PQCrypto\Compat::mldsa65_seed_keypair($seed);
        return $pair['verificationKey']->bytes();
    }

    /** ML-DSA-65 signature (3309 bytes) over $message with a context string (domain separation). */
    public static function mldsa_sign($seed, $message, $ctx) {
        self::need();
        self::check_seed($seed);
        return \ParagonIE\PQCrypto\Compat::mldsa65_sign($seed, (string) $message, (string) $ctx)->bytes();
    }

    /** False for a wrong signature, wrong sizes or any library error. */
    public static function mldsa_verify($vk, $sig, $message, $ctx) {
        if (!self::available()) return false;
        if (!is_string($vk) || strlen($vk) !== self::MLDSA_VK_BYTES || !is_string($sig) || strlen($sig) !== self::MLDSA_SIG_BYTES) return false;
        try {
            return \ParagonIE\PQCrypto\Compat::mldsa65_verify($vk, $sig, (string) $message, (string) $ctx) === true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    // --- Self test ---

    /**
     * Runs known-answer tests and round trips. Returns rows of
     * ['label' => string, 'ok' => bool, 'info' => string].
     * The expected values were produced with PHP 8.3 and PHP 8.6 and cross-checked against an
     * independent implementation.
     */
    public static function selftest() {
        $rows = [];
        $add = static function ($label, $ok, $info = '') use (&$rows) {
            $rows[] = ['label' => $label, 'ok' => (bool) $ok, 'info' => (string) $info];
        };
        $add('64-bit PHP ' . PHP_VERSION, PHP_INT_SIZE === 8);
        $add('sodium', function_exists('sodium_crypto_scalarmult'));
        if (!self::available()) {
            $add('library', false, self::$reason);
            return $rows;
        }
        $add('library', true, self::$source);
        $ms = static function ($t) { return number_format((microtime(true) - $t) * 1000, 1) . ' ms'; };
        try {
            $add('KAT X-Wing', hash('sha256', self::xwing_public(hash('sha256', 'tegatai-xwing', true))) === '63f6dbc4b16dbb2e68bbf84951a3e8a66a9ea9f034b22264257f568720c461b0');
            $add('KAT ML-DSA-65', hash('sha256', self::mldsa_public(hash('sha256', 'tegatai-mldsa', true))) === '870a47a9a4adeccdaa5de338d65ec329d79c934c91fb5809e9ba3e328f58a198');

            $seed = random_bytes(self::SEED_BYTES);
            $t = microtime(true);
            $pk = self::xwing_public($seed);
            $e = self::xwing_encaps($pk);
            $k = self::xwing_decaps($seed, $e['ct']);
            $add('X-Wing round trip', hash_equals($e['key'], $k), $ms($t));
            $bad = $e['ct'];
            $bad[10] = chr(ord($bad[10]) ^ 1);
            $add('X-Wing tampered ciphertext', !hash_equals($e['key'], self::xwing_decaps($seed, $bad)));

            $seed = random_bytes(self::SEED_BYTES);
            $t = microtime(true);
            $vk = self::mldsa_public($seed);
            $sig = self::mldsa_sign($seed, 'tegatai selftest', 'tegatai-selftest');
            $ok = self::mldsa_verify($vk, $sig, 'tegatai selftest', 'tegatai-selftest');
            $add('ML-DSA-65 sign/verify', $ok, $ms($t));
            $add('ML-DSA-65 tampered message', !self::mldsa_verify($vk, $sig, 'tegatai selftesT', 'tegatai-selftest'));
            $add('ML-DSA-65 wrong context', !self::mldsa_verify($vk, $sig, 'tegatai selftest', 'other'));
        } catch (\Throwable $e) {
            $add('exception', false, get_class($e) . ': ' . $e->getMessage());
        }
        $add('memory peak', true, size_format(memory_get_peak_usage(true)));
        return $rows;
    }

    /** True when every self-test row passed (cached for a day; used for the status lines). */
    public static function selftest_ok() {
        $cached = get_transient('tegatai_pq_selftest');
        if (is_array($cached) && isset($cached['v'], $cached['ok']) && $cached['v'] === TEGATAI_VERSION . '|' . PHP_VERSION) {
            return (bool) $cached['ok'];
        }
        $ok = true;
        foreach (self::selftest() as $row) {
            if (!$row['ok']) { $ok = false; break; }
        }
        set_transient('tegatai_pq_selftest', ['v' => TEGATAI_VERSION . '|' . PHP_VERSION, 'ok' => $ok], DAY_IN_SECONDS);
        return $ok;
    }

    // --- Key files ---

    /**
     * Reads 32-byte seeds and public keys from a key file written by one of the keygen commands.
     * Returns the decoded values of the requested fields ('' when missing or of the wrong size).
     *
     * @param array<string,int> $fields field name => expected byte length
     */
    public static function read_key_file($file, array $fields) {
        $out = array_fill_keys(array_keys($fields), '');
        if ($file === '' || !@is_file($file) || !@is_readable($file)) return $out;
        $data = include $file;
        if (!is_array($data)) return $out;
        foreach ($fields as $name => $len) {
            if (!isset($data[$name]) || !is_string($data[$name])) continue;
            $raw = base64_decode(trim($data[$name]), true);
            if (is_string($raw) && strlen($raw) === $len) $out[$name] = $raw;
        }
        return $out;
    }

    /** Shell command (as the site's PHP-FPM user) that writes a key file without overwriting one. */
    public static function keygen_shell($file, $wp_cli_args) {
        if ($file === '') return __('First set the path of the secrets file in wp-config.php (Secrets tab): define(\'TEGATAI_SECRETS_FILE\', \'/path/outside/webroot/tegatai-secrets.php\');', 'tegatai-secure');
        $sh = static function ($v) { return "'" . str_replace("'", "'\\''", (string) $v) . "'"; };
        return 'mkdir -p ' . $sh(dirname($file)) . ' && chmod 700 ' . $sh(dirname($file))
            . ' && (umask 077; wp ' . $wp_cli_args . ' --path=' . $sh(untrailingslashit(ABSPATH)) . ' > ' . $sh($file . '.new') . ')'
            . ' && mv -n ' . $sh($file . '.new') . ' ' . $sh($file);
    }
}

/**
 * WP-CLI self test of the post-quantum code. Run it as the site's PHP-FPM user (never as root).
 */
if (defined('WP_CLI') && WP_CLI) {
    /**
     * Checks that the post-quantum code (X-Wing, ML-DSA-65) works with this PHP.
     */
    WP_CLI::add_command('tegatai pq-selftest', function () {
        $fail = 0;
        foreach (Tegatai_PQ::selftest() as $row) {
            if (!$row['ok']) $fail++;
            WP_CLI::log(sprintf('%s %s%s', $row['ok'] ? '[OK]  ' : '[FAIL]', $row['label'], $row['info'] !== '' ? '  (' . $row['info'] . ')' : ''));
        }
        delete_transient('tegatai_pq_selftest');
        if ($fail) WP_CLI::error($fail . ' check(s) failed.');
        WP_CLI::success('Post-quantum self test passed.');
    });
}
