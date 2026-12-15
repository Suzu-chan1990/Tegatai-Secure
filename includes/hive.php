<?php
if (!defined('ABSPATH')) { exit; }

class Tegatai_Hive {
    const MAX_RETRIES  = 4;

    public function __construct() {
        add_action('rest_api_init', [$this, 'register_rest_route']);
        add_action('admin_menu', [$this, 'register_page'], 20);
        add_action('tegatai_ip_banned', [$this, 'broadcast_ban'], 10, 3);
        add_action('wp_ajax_tegatai_hive_test', [$this, 'ajax_test_connection']);
        add_action('wp_ajax_tegatai_sudo_hive', [$this, 'ajax_sudo_hive']);
        add_action('wp_login', [$this, 'remember_admin_ip'], 10, 2);

        // Background Worker Queue
        add_action('tegatai_hive_retry_cron', [$this, 'process_retry_queue']);
        add_action('tegatai_hive_flush', [$this, 'process_retry_queue']);
        add_action('tegatai_hive_status_cron', [__CLASS__, 'push_epoch'], 5);
        add_action('tegatai_hive_status_cron', [__CLASS__, 'push_status']);
        add_action('init', [$this, 'init_cron']);
    }

    public function init_cron() {
        if (!wp_next_scheduled('tegatai_hive_retry_cron')) {
            wp_schedule_event(time(), 'hourly', 'tegatai_hive_retry_cron');
        }
        if (!wp_next_scheduled('tegatai_hive_status_cron')) {
            wp_schedule_event(time() + 300, 'hourly', 'tegatai_hive_status_cron');
        }
    }

    public function register_rest_route() {
        register_rest_route('tegatai/v1', '/hive/receive', [
            'methods' => 'POST',
            'callback' => [$this, 'receive_ban'],
            'permission_callback' => '__return_true'
        ]);
    }

    // --- Configuration helpers ---

    private static function get_options() {
        $ops = get_option('tegatai_hive_options', []);
        return is_array($ops) ? $ops : [];
    }

    private static function get_shared_secret($ops) {
        // Secrets file / wp-config.php; a database copy from older versions is only read until it is moved.
        return tegatai_secret('TEGATAI_HIVE_SECRET');
    }

    /**
     * Peers are configured one per line as "URL", "URL | pair-secret", "URL | ed25519:<public key>"
     * or "URL | pq:<public keys>".
     * - pq (protocol v3, post-quantum hybrid): every message is signed with Ed25519 and ML-DSA-65
     *   (both must verify) and encrypted with X-Wing (X25519 + ML-KEM-768). The key token holds the
     *   peer's three public keys (Ed25519 | ML-DSA-65 | X-Wing, 3200 bytes, base64).
     * - ed25519 (protocol v2): the peer signs with its own private key; this node only knows the
     *   public key. A compromised peer can never impersonate another node, and messages are
     *   encrypted end to end (X25519 derived from the same keys).
     * - pair secret / shared secret (protocol v1, HMAC-SHA256): kept for nodes that are not
     *   switched yet. A pair secret is shared only between this node and that peer.
     */
    public static function get_peers($ops = null) {
        $ops = $ops ?? self::get_options();
        $raw = isset($ops['node_urls']) ? (string)$ops['node_urls'] : '';
        $peers = [];
        foreach (explode("\n", str_replace(["\r\n", "\r"], "\n", $raw)) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') continue;
            $parts = array_map('trim', explode('|', $line, 2));
            $url = esc_url_raw($parts[0]);
            if (!$url) continue;
            $second = isset($parts[1]) ? $parts[1] : '';
            $pubkey = '';
            $pq = null;
            if (stripos($second, 'pq:') === 0) {
                $pq = self::decode_pq_public_key(substr($second, 3));
                if ($pq === null) continue; // invalid key: never fall back to a weaker mode
                $pubkey = $pq['ed'];
                $second = '';
            } elseif (stripos($second, 'ed25519:') === 0) {
                $pubkey = self::decode_public_key(substr($second, 8));
                if ($pubkey === '') continue; // invalid key: never fall back to a weaker mode
                $second = '';
            }
            $peers[self::normalize_node($url)] = [
                'url'    => untrailingslashit($url),
                'secret' => $second,
                'pubkey' => $pubkey, // Ed25519 key (v2, and the classical half of v3)
                'pq'     => $pq,     // null or ['ed', 'mldsa', 'xwing'] (v3)
            ];
        }
        return $peers;
    }

    private static function normalize_node($url) {
        $url = strtolower(trim((string)$url));
        $url = preg_replace('#^https?://#', '', $url);
        return untrailingslashit($url);
    }

    private static function secret_for_peer($peer, $ops) {
        if (!empty($peer['secret'])) return $peer['secret'];
        return self::get_shared_secret($ops);
    }

    // --- Ed25519 node key (protocol v2) ---

    public static function sodium_available() {
        return function_exists('sodium_crypto_sign_detached') && function_exists('sodium_crypto_box');
    }

    /**
     * Private key file next to tegatai-secrets.php (outside the web root); '' while neither
     * TEGATAI_SECRETS_FILE nor TEGATAI_HIVE_KEY_FILE is set in wp-config.php.
     */
    public static function key_file() {
        if (defined('TEGATAI_HIVE_KEY_FILE')) return (string) TEGATAI_HIVE_KEY_FILE;
        $secrets = tegatai_secrets_file();
        return $secrets === '' ? '' : dirname($secrets) . '/tegatai-hive-key.php';
    }

    /**
     * This node's Ed25519 secret key (64 bytes) or ''. Read from TEGATAI_HIVE_PRIVATE_KEY
     * (wp-config.php) or from the key file written by "wp tegatai hive-keygen".
     * Tegatai never creates this key on its own.
     */
    public static function own_secret_key() {
        static $key = null;
        if ($key !== null) return $key;
        $key = '';
        if (!self::sodium_available()) return $key;
        $b64 = '';
        if (defined('TEGATAI_HIVE_PRIVATE_KEY')) {
            $b64 = (string) TEGATAI_HIVE_PRIVATE_KEY;
        } else {
            $file = self::key_file();
            if ($file !== '' && @is_file($file) && @is_readable($file)) {
                $data = include $file;
                if (is_array($data) && isset($data['private_key']) && is_string($data['private_key'])) $b64 = $data['private_key'];
            }
        }
        $raw = base64_decode(preg_replace('/^ed25519:/i', '', trim($b64)), true);
        if (is_string($raw) && strlen($raw) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) $key = $raw;
        return $key;
    }

    /** Public key of this node as "ed25519:<base64>" or ''. */
    public static function own_public_key() {
        $sk = self::own_secret_key();
        return $sk === '' ? '' : 'ed25519:' . base64_encode(sodium_crypto_sign_publickey_from_secretkey($sk));
    }

    private static function decode_public_key($b64) {
        if (!self::sodium_available()) return '';
        $raw = base64_decode(trim((string) $b64), true);
        return (is_string($raw) && strlen($raw) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) ? $raw : '';
    }

    // --- Post-quantum node key (protocol v3) ---

    const PQ_CTX = 'tegatai-hive-v3';

    /**
     * Separate post-quantum key file next to tegatai-secrets.php; the Ed25519 key file stays as
     * it is. '' while neither TEGATAI_SECRETS_FILE nor TEGATAI_HIVE_PQ_KEY_FILE is set.
     */
    public static function pq_key_file() {
        if (defined('TEGATAI_HIVE_PQ_KEY_FILE')) return (string) TEGATAI_HIVE_PQ_KEY_FILE;
        $secrets = tegatai_secrets_file();
        return $secrets === '' ? '' : dirname($secrets) . '/tegatai-hive-pq-key.php';
    }

    /**
     * Seeds of this node's v3 keys or null: ['ed_sk' => 64-byte Ed25519 secret key,
     * 'ed_pk' => 32 bytes, 'mldsa' => 32-byte seed, 'xwing' => 32-byte seed].
     * Read from the key file written by "wp tegatai hive-keygen --pq"; never created by Tegatai.
     */
    public static function pq_own_keys() {
        static $keys = false;
        if ($keys !== false) return $keys;
        $keys = null;
        if (!self::sodium_available() || !Tegatai_PQ::available()) return $keys;
        $data = Tegatai_PQ::read_key_file(self::pq_key_file(), [
            'ed25519_seed' => Tegatai_PQ::SEED_BYTES,
            'mldsa65_seed' => Tegatai_PQ::SEED_BYTES,
            'xwing_seed'   => Tegatai_PQ::SEED_BYTES,
        ]);
        if ($data['ed25519_seed'] === '' || $data['mldsa65_seed'] === '' || $data['xwing_seed'] === '') return $keys;
        $pair = sodium_crypto_sign_seed_keypair($data['ed25519_seed']);
        $keys = [
            'ed_sk' => sodium_crypto_sign_secretkey($pair),
            'ed_pk' => sodium_crypto_sign_publickey($pair),
            'mldsa' => $data['mldsa65_seed'],
            'xwing' => $data['xwing_seed'],
        ];
        sodium_memzero($pair);
        return $keys;
    }

    /** Public key token of this node as "pq:<base64>" or ''. */
    public static function own_pq_public_key() {
        $k = self::pq_own_keys();
        if ($k === null) return '';
        try {
            return 'pq:' . base64_encode($k['ed_pk'] . Tegatai_PQ::mldsa_public($k['mldsa']) . Tegatai_PQ::xwing_public($k['xwing']));
        } catch (\Throwable $e) {
            return '';
        }
    }

    /** ['ed' => 32, 'mldsa' => 1952, 'xwing' => 1216 bytes] from a "pq:" token, or null. */
    private static function decode_pq_public_key($b64) {
        $raw = base64_decode(preg_replace('/\s+/', '', (string) $b64), true);
        $ed = 32; // Ed25519 public key (literal: the sodium constants may be missing)
        if (!is_string($raw) || strlen($raw) !== $ed + Tegatai_PQ::MLDSA_VK_BYTES + Tegatai_PQ::XWING_PK_BYTES) return null;
        return [
            'ed'    => substr($raw, 0, $ed),
            'mldsa' => substr($raw, $ed, Tegatai_PQ::MLDSA_VK_BYTES),
            'xwing' => substr($raw, $ed + Tegatai_PQ::MLDSA_VK_BYTES),
        ];
    }

    /**
     * Creates new v3 seeds and returns the key file content plus the public key token.
     *
     * @return array{php:string,public:string}|WP_Error
     */
    public static function new_pq_key_file_content() {
        if (!self::sodium_available()) return new WP_Error('sodium', 'The PHP sodium extension is missing.');
        if (!Tegatai_PQ::available()) return new WP_Error('pq', Tegatai_PQ::reason());
        $ed = random_bytes(Tegatai_PQ::SEED_BYTES);
        $ml = random_bytes(Tegatai_PQ::SEED_BYTES);
        $xw = random_bytes(Tegatai_PQ::SEED_BYTES);
        try {
            $pair = sodium_crypto_sign_seed_keypair($ed);
            $public = 'pq:' . base64_encode(sodium_crypto_sign_publickey($pair) . Tegatai_PQ::mldsa_public($ml) . Tegatai_PQ::xwing_public($xw));
            sodium_memzero($pair);
        } catch (\Throwable $e) {
            return new WP_Error('pq', $e->getMessage());
        }
        $php = "<?php\n// Tegatai Hive post-quantum key (Ed25519 + ML-DSA-65 + X-Wing) of " . home_url() . ". Never share or copy this file to another site.\n"
             . "if ( ! defined( 'ABSPATH' ) ) exit;\n"
             . "return [ 'ed25519_seed' => '" . base64_encode($ed) . "', 'mldsa65_seed' => '" . base64_encode($ml) . "', 'xwing_seed' => '" . base64_encode($xw) . "', 'created' => '" . gmdate('c') . "' ];\n";
        sodium_memzero($ed);
        sodium_memzero($ml);
        sodium_memzero($xw);
        return ['php' => $php, 'public' => $public];
    }

    // Shell command (run as the site's PHP-FPM user) that creates the post-quantum key file without overwriting one.
    public static function pq_keygen_command() {
        return Tegatai_PQ::keygen_shell(self::pq_key_file(), 'tegatai hive-keygen --pq');
    }

    /**
     * Creates a new Ed25519 key pair and returns the content of the key file plus the public key.
     * Tegatai never writes key files itself: the WP-CLI command prints the content and the
     * administrator redirects it into the key file (see the command in the Hive screen).
     *
     * @return array{php:string,public:string}|WP_Error
     */
    public static function new_key_file_content() {
        if (!self::sodium_available()) return new WP_Error('sodium', 'The PHP sodium extension is missing.');
        $pair = sodium_crypto_sign_keypair();
        $sk   = sodium_crypto_sign_secretkey($pair);
        $pk   = sodium_crypto_sign_publickey($pair);
        $php  = "<?php\n// Tegatai Hive private key (Ed25519) of " . home_url() . ". Never share or copy this file to another site.\n"
              . "if ( ! defined( 'ABSPATH' ) ) exit;\n"
              . "return [ 'private_key' => '" . base64_encode($sk) . "', 'created' => '" . gmdate('c') . "' ];\n";
        sodium_memzero($sk);
        sodium_memzero($pair);
        return ['php' => $php, 'public' => 'ed25519:' . base64_encode($pk)];
    }

    // Shell command (run as the site's PHP-FPM user) that creates the key file without overwriting one.
    public static function keygen_command() {
        $file = self::key_file();
        if ($file === '') return __('First set the path of the secrets file in wp-config.php (Secrets tab): define(\'TEGATAI_SECRETS_FILE\', \'/path/outside/webroot/tegatai-secrets.php\');', 'tegatai-secure');
        $sh = static function ($v) { return "'" . str_replace("'", "'\\''", (string) $v) . "'"; };
        return 'mkdir -p ' . $sh(dirname($file)) . ' && chmod 700 ' . $sh(dirname($file))
            . ' && (umask 077; wp tegatai hive-keygen --path=' . $sh(untrailingslashit(ABSPATH)) . ' > ' . $sh($file . '.new') . ')'
            . ' && mv -n ' . $sh($file . '.new') . ' ' . $sh($file);
    }

    // --- Never-ban protection ---

    public function remember_admin_ip($user_login, $user) {
        if (!($user instanceof WP_User) || !user_can($user, 'manage_options')) return;
        $ip = Tegatai_Logger::get_ip();
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return;
        $ips = get_option('tegatai_hive_admin_ips', []);
        if (!is_array($ips)) $ips = [];
        $ips[$ip] = time();
        $cutoff = time() - 30 * DAY_IN_SECONDS;
        $ips = array_filter($ips, function ($t) use ($cutoff) { return $t >= $cutoff; });
        arsort($ips);
        update_option('tegatai_hive_admin_ips', array_slice($ips, 0, 20, true), false);
    }

    /**
     * IPs that the Hive never bans and never broadcasts: loopback, this server, private/reserved
     * ranges, the firewall whitelists, the Hive allowlist, and IPs admins logged in from (30 days).
     */
    public static function is_protected_ip($ip, $ops = null) {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return true;
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return true;
        $server_ip = tegatai_server_ip('SERVER_ADDR');
        if ($server_ip !== '' && $ip === $server_ip) return true;

        $ops = $ops ?? self::get_options();
        $teg = tegatai_get_setting('tegatai_options', []);
        $lists = [
            $ops['protected_ips'] ?? '',
            is_array($teg) ? ($teg['whitelist_ips'] ?? '') : '',
            is_array($teg) ? ($teg['waf_whitelist_ips'] ?? '') : '',
        ];
        foreach ($lists as $list) {
            foreach (preg_split('/[\s,;]+/', (string)$list) as $entry) {
                if ($entry !== '' && Tegatai_Logger::ip_in_range($ip, $entry)) return true;
            }
        }

        $admin_ips = get_option('tegatai_hive_admin_ips', []);
        return is_array($admin_ips) && isset($admin_ips[$ip]);
    }

    // --- Ban storage (expiring, separate from the manual blacklist) ---

    private static function store_ban($ip, $node, $reason, $level, $ttl) {
        // Shared, expiring ban list enforced by the firewall; does not re-broadcast.
        return Tegatai_Bans::add($ip, $ttl, $reason, 'hive:' . $node, $level);
    }

    private static function ban_ttl($ops) {
        $hours = isset($ops['ban_ttl_hours']) ? (int)$ops['ban_ttl_hours'] : 24;
        return max(1, min(720, $hours)) * HOUR_IN_SECONDS;
    }

    // --- Inbound ---

    public function receive_ban(WP_REST_Request $request) {
        $ops = self::get_options();
        if (empty($ops['enable_hive'])) {
            return new WP_Error('disabled', 'Hive network is disabled on this node.', ['status' => 403]);
        }

        $raw_body = $request->get_body();
        $signature = (string)$request->get_header('X-Tegatai-Signature');
        $claimed_node = self::normalize_node((string)$request->get_header('X-Tegatai-Node'));

        if (empty($raw_body) || $signature === '') {
            return new WP_Error('bad_request', 'Missing payload or signature.', ['status' => 400]);
        }

        $peers = self::get_peers($ops);
        $peer = ($claimed_node !== '' && isset($peers[$claimed_node])) ? $peers[$claimed_node] : null;

        if ($signature === 'pq-hybrid') {
            return $this->receive_v3($raw_body, $claimed_node, $peer, $ops);
        }
        // Post-quantum only: v1 and v2 messages are refused
        if (!empty($ops['pq_only'])) {
            return new WP_Error('unauthorized', 'This node only accepts post-quantum (v3) messages.', ['status' => 403]);
        }
        // A peer with a post-quantum key must never be accepted over v2 or v1 (downgrade)
        if ($peer && !empty($peer['pq'])) {
            return new WP_Error('unauthorized', 'This peer uses post-quantum keys; only v3 messages are accepted.', ['status' => 403]);
        }

        if (stripos($signature, 'ed25519:') === 0) {
            return $this->receive_v2($raw_body, substr($signature, 8), $claimed_node, $peer, $ops);
        }

        // Protocol v1 (HMAC). A peer with an Ed25519 key must never be accepted over HMAC (downgrade).
        if ($peer && !empty($peer['pubkey'])) {
            return new WP_Error('unauthorized', 'This peer uses Ed25519; HMAC is not accepted.', ['status' => 403]);
        }

        // Pick the key by the claimed sender. Unknown or anonymous senders are only accepted
        // with the shared secret, and only while strict peer mode is off (legacy nodes).
        if ($peer) {
            $secret = self::secret_for_peer($peer, $ops);
            $node_label = $peer['url'];
        } elseif (empty($ops['strict_peers'])) {
            $secret = self::get_shared_secret($ops);
            $node_label = 'legacy:' . ($claimed_node !== '' ? $claimed_node : 'unknown');
        } else {
            return new WP_Error('unknown_peer', 'Sender is not a configured peer.', ['status' => 403]);
        }
        if (empty($secret)) {
            return new WP_Error('disabled', 'No secret configured for this peer.', ['status' => 403]);
        }

        $expected_signature = hash_hmac('sha256', $raw_body, $secret);
        if (!hash_equals($expected_signature, $signature)) {
            return new WP_Error('unauthorized', 'HMAC Signature verification failed.', ['status' => 403]);
        }

        $data = json_decode($raw_body, true);
        if (json_last_error() !== JSON_ERROR_NONE || !is_array($data) || empty($data['timestamp']) || empty($data['req_id'])) {
            return new WP_Error('invalid_payload', 'Malformed payload data.', ['status' => 400]);
        }

        // The signed node must match the header, otherwise a peer could relay foreign payloads.
        if (isset($data['node']) && self::normalize_node($data['node']) !== $claimed_node) {
            return new WP_Error('invalid_payload', 'Node mismatch.', ['status' => 403]);
        }
        // Since 2.0 the recipient is signed too: a message for another node is rejected
        // (older senders do not send it yet).
        if (isset($data['to']) && self::normalize_node($data['to']) !== self::normalize_node(home_url())) {
            return new WP_Error('invalid_payload', 'Message is addressed to another node.', ['status' => 403]);
        }

        $check = self::check_fresh($data);
        if (is_wp_error($check)) return $check;

        return self::apply_payload($data, $node_label, $ops);
    }

    /**
     * Protocol v2: Ed25519 signature over the raw body, payload encrypted with crypto_box
     * (X25519 keys derived from both nodes' Ed25519 keys). Only configured peers with a key.
     */
    private function receive_v2($raw_body, $signature_b64, $claimed_node, $peer, $ops) {
        if (!$peer || empty($peer['pubkey'])) {
            return new WP_Error('unknown_peer', 'Sender is not a configured Ed25519 peer.', ['status' => 403]);
        }
        $sk = self::own_secret_key();
        if ($sk === '') {
            return new WP_Error('no_key', 'This node has no Hive key yet (see the Hive screen).', ['status' => 403]);
        }
        $sig = base64_decode(trim($signature_b64), true);
        if (!is_string($sig) || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($sig, $raw_body, $peer['pubkey'])) {
            return new WP_Error('unauthorized', 'Ed25519 signature verification failed.', ['status' => 403]);
        }

        $data = json_decode($raw_body, true);
        if (!is_array($data) || (int)($data['v'] ?? 0) !== 2 || empty($data['timestamp']) || empty($data['req_id']) || empty($data['nonce']) || empty($data['box'])) {
            return new WP_Error('invalid_payload', 'Malformed payload data.', ['status' => 400]);
        }
        if (self::normalize_node($data['node'] ?? '') !== $claimed_node) {
            return new WP_Error('invalid_payload', 'Node mismatch.', ['status' => 403]);
        }
        if (self::normalize_node($data['to'] ?? '') !== self::normalize_node(home_url())) {
            return new WP_Error('invalid_payload', 'Message is addressed to another node.', ['status' => 403]);
        }

        $check = self::check_fresh($data);
        if (is_wp_error($check)) return $check;

        $nonce = base64_decode((string)$data['nonce'], true);
        $box   = base64_decode((string)$data['box'], true);
        $plain = false;
        if (is_string($nonce) && strlen($nonce) === SODIUM_CRYPTO_BOX_NONCEBYTES && is_string($box)) {
            $kp = sodium_crypto_box_keypair_from_secretkey_and_publickey(
                sodium_crypto_sign_ed25519_sk_to_curve25519($sk),
                sodium_crypto_sign_ed25519_pk_to_curve25519($peer['pubkey'])
            );
            $plain = sodium_crypto_box_open($box, $nonce, $kp);
            sodium_memzero($kp);
        }
        $payload = is_string($plain) ? json_decode($plain, true) : null;
        if (!is_array($payload)) {
            return new WP_Error('unauthorized', 'Payload could not be decrypted.', ['status' => 403]);
        }

        return self::apply_payload($payload, $peer['url'], $ops);
    }

    /**
     * Protocol v3 (post-quantum hybrid). Body: {"v":3,"msg":"<inner JSON>","sig_ed25519":…,"sig_mldsa65":…}.
     * Both signatures over the inner JSON must verify with the peer's keys (Ed25519 first, it is
     * cheap, so unsigned junk never reaches ML-DSA). The inner JSON carries the X-Wing ciphertext
     * and the payload encrypted with XChaCha20-Poly1305 under a key derived from the shared key.
     */
    private function receive_v3($raw_body, $claimed_node, $peer, $ops) {
        if (!$peer || empty($peer['pq'])) {
            return new WP_Error('unknown_peer', 'Sender is not a configured post-quantum peer.', ['status' => 403]);
        }
        if (!Tegatai_PQ::available()) {
            return new WP_Error('no_pq', 'Post-quantum code is not available on this node.', ['status' => 403]);
        }
        $own = self::pq_own_keys();
        if ($own === null) {
            return new WP_Error('no_key', 'This node has no post-quantum Hive key yet (see the Hive screen).', ['status' => 403]);
        }
        if (strlen($raw_body) > 65536) {
            return new WP_Error('invalid_payload', 'Message too large.', ['status' => 400]);
        }
        $outer = json_decode($raw_body, true);
        if (!is_array($outer) || (int) ($outer['v'] ?? 0) !== 3 || !isset($outer['msg'], $outer['sig_ed25519'], $outer['sig_mldsa65']) || !is_string($outer['msg'])) {
            return new WP_Error('invalid_payload', 'Malformed payload data.', ['status' => 400]);
        }
        $msg    = $outer['msg'];
        $sig_ed = base64_decode((string) $outer['sig_ed25519'], true);
        $sig_pq = base64_decode((string) $outer['sig_mldsa65'], true);
        if (!is_string($sig_ed) || strlen($sig_ed) !== SODIUM_CRYPTO_SIGN_BYTES
            || !sodium_crypto_sign_verify_detached($sig_ed, self::PQ_CTX . "\0" . $msg, $peer['pq']['ed'])
            || !is_string($sig_pq) || !Tegatai_PQ::mldsa_verify($peer['pq']['mldsa'], $sig_pq, $msg, self::PQ_CTX)) {
            return new WP_Error('unauthorized', 'Post-quantum signature verification failed (Ed25519 + ML-DSA-65).', ['status' => 403]);
        }

        $data = json_decode($msg, true);
        if (!is_array($data) || (int) ($data['v'] ?? 0) !== 3 || empty($data['timestamp']) || empty($data['req_id']) || empty($data['kem']) || empty($data['nonce']) || empty($data['box'])) {
            return new WP_Error('invalid_payload', 'Malformed payload data.', ['status' => 400]);
        }
        if (self::normalize_node($data['node'] ?? '') !== $claimed_node) {
            return new WP_Error('invalid_payload', 'Node mismatch.', ['status' => 403]);
        }
        if (self::normalize_node($data['to'] ?? '') !== self::normalize_node(home_url())) {
            return new WP_Error('invalid_payload', 'Message is addressed to another node.', ['status' => 403]);
        }

        $check = self::check_fresh($data);
        if (is_wp_error($check)) return $check;

        $ct    = base64_decode((string) $data['kem'], true);
        $nonce = base64_decode((string) $data['nonce'], true);
        $box   = base64_decode((string) $data['box'], true);
        $plain = false;
        if (is_string($ct) && strlen($ct) === Tegatai_PQ::XWING_CT_BYTES && is_string($nonce)
            && strlen($nonce) === SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES && is_string($box)) {
            try {
                $seed = $own['xwing'];
                if (isset($data['epoch'])) {
                    // Encrypted to a daily key: it must still exist (deleted after two days)
                    $seeds = self::epoch_seeds();
                    $seed = $seeds[(int) $data['epoch']] ?? '';
                    if ($seed === '') {
                        return new WP_Error('unauthorized', 'Daily key of this message has expired.', ['status' => 403]);
                    }
                }
                $key = self::pq_box_key(Tegatai_PQ::xwing_decaps($seed, $ct));
                $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($box, self::PQ_CTX . $ct, $nonce, $key);
                sodium_memzero($key);
            } catch (\Throwable $e) {
                $plain = false;
            }
        }
        $payload = is_string($plain) ? json_decode($plain, true) : null;
        if (!is_array($payload)) {
            return new WP_Error('unauthorized', 'Payload could not be decrypted.', ['status' => 403]);
        }

        // Status reports and daily keys are only accepted over v3
        if (($payload['type'] ?? '') === 'status') {
            return self::store_status($payload, $peer, $claimed_node);
        }
        if (($payload['type'] ?? '') === 'epoch') {
            return self::store_epoch($payload, $claimed_node);
        }
        return self::apply_payload($payload, $peer['url'], $ops);
    }

    /** Payload key of a v3 message from the X-Wing shared key (HKDF-SHA256, own label). */
    private static function pq_box_key($shared) {
        return hash_hkdf('sha256', $shared, SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, self::PQ_CTX . '-box');
    }

    /** Timestamp window and one-time request ID (replay protection), same for v1, v2 and v3. */
    private static function check_fresh(array $data) {
        if (abs(time() - intval($data['timestamp'])) > 60) {
            return new WP_Error('replay_attack', 'Request expired (Time drift > 60s).', ['status' => 403]);
        }
        // Atomic claim; the nonce outlives the full ±60 s timestamp window.
        if (!tegatai_claim_nonce('tegatai_hive_req_' . md5((string)$data['req_id']), 180)) {
            return new WP_Error('duplicate_request', 'Request ID already processed.', ['status' => 429]);
        }
        return true;
    }

    /** Applies a verified ban (or answers a connection test). */
    private static function apply_payload(array $data, $node_label, $ops) {
        if (isset($data['type']) && $data['type'] !== '') {
            return new WP_Error('invalid_payload', 'Unsupported message type for this protocol version.', ['status' => 400]);
        }
        if (!empty($data['is_test'])) {
            return rest_ensure_response(['success' => true, 'message' => 'Signature verified. Connection successful.']);
        }

        $ip = sanitize_text_field($data['ip'] ?? '');
        $reason = sanitize_text_field($data['reason'] ?? '');
        $level = sanitize_text_field($data['level'] ?? 'critical');

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return new WP_Error('invalid_ip', 'Invalid IP address format.', ['status' => 400]);
        }

        if (self::is_protected_ip($ip, $ops)) {
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('HIVE-DENY', "Ignored ban for protected IP $ip from $node_label");
            return new WP_Error('protected_ip', 'This IP address is protected on this node.', ['status' => 403]);
        }

        // Cap bans per peer, so a compromised peer cannot flood the ban list.
        $limit = (int) apply_filters('tegatai_hive_max_bans_per_peer_hour', 100);
        $rate_key = 'tegatai_hive_rate_' . md5($node_label);
        $count = (int) get_transient($rate_key);
        if ($count >= $limit) {
            return new WP_Error('rate_limited', 'Too many bans from this peer.', ['status' => 429]);
        }
        set_transient($rate_key, $count + 1, HOUR_IN_SECONDS);

        if (self::store_ban($ip, $node_label, $reason, $level, self::ban_ttl($ops))) {
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('HIVE-SYNC', "Applied network ban for $ip from $node_label. Level: [$level]. Reason: $reason");
            // New ban from a peer (not re-broadcast); used by the AbuseIPDB reporter
            do_action('tegatai_hive_ban_applied', $ip, $reason, $level, $node_label);
        }

        return rest_ensure_response(['success' => true, 'message' => 'Threat successfully synced to local node.']);
    }

    // --- Forward secrecy: daily X-Wing keys (protocol v3) ---

    /**
     * Every node keeps a fresh X-Wing key per UTC day ("epoch") next to its long-term key and
     * announces the public half to its v3 peers (inside the signed v3 message). Peers encrypt to
     * that daily key; seeds older than the previous day are deleted. A key stolen later therefore
     * cannot decrypt recorded older messages. Without a daily key of the peer (not announced yet,
     * peer on an older version) the long-term key is used as before.
     *
     * The seeds live in a private file of the data folder (random name, PHP exit guard, 0600):
     * they change every day and are deleted automatically, unlike the long-term key files.
     */
    public static function epoch_now() {
        return intdiv(time(), DAY_IN_SECONDS);
    }

    private static function epoch_file() {
        return tegatai_private_file('hive-epoch.php');
    }

    /** Reads (and with $rotate also creates/rotates) the own daily seeds: [epoch => 32-byte seed]. */
    private static function epoch_seeds($rotate = false) {
        $file = self::epoch_file();
        if (!$rotate && !is_file($file)) return [];
        if ($rotate) wp_mkdir_p(dirname($file));
        $fh = @fopen($file, $rotate ? 'c+' : 'r'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- locked read-modify-write of a private data file
        if (!$fh) return [];
        flock($fh, $rotate ? LOCK_EX : LOCK_SH);
        $raw = stream_get_contents($fh);
        $seeds = [];
        $pos = is_string($raw) ? strpos($raw, "\n") : false;
        $json = $pos !== false ? json_decode(substr($raw, $pos + 1), true) : null;
        if (is_array($json)) {
            foreach ($json as $e => $b64) {
                $s = base64_decode((string) $b64, true);
                if (is_string($s) && strlen($s) === Tegatai_PQ::SEED_BYTES) $seeds[(int) $e] = $s;
            }
        }
        if ($rotate) {
            $now = self::epoch_now();
            $changed = false;
            foreach (array_keys($seeds) as $e) {
                if ($e < $now - 1 || $e > $now + 1) { unset($seeds[$e]); $changed = true; }
            }
            if (!isset($seeds[$now])) { $seeds[$now] = random_bytes(Tegatai_PQ::SEED_BYTES); $changed = true; }
            if ($changed) {
                $out = [];
                foreach ($seeds as $e => $s) $out[$e] = base64_encode($s);
                ftruncate($fh, 0);
                rewind($fh);
                fwrite($fh, "<?php exit; ?>\n" . wp_json_encode($out)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                fflush($fh);
                @chmod($file, 0600); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- private file, may be refused on some hosts
            }
        }
        flock($fh, LOCK_UN);
        fclose($fh); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        return $seeds;
    }

    /** Daily public keys of peers: [node => [epoch => 1216-byte key]] (public data). */
    private static function peer_epochs() {
        $all = get_option('tegatai_hive_epoch_peers', []);
        return is_array($all) ? $all : [];
    }

    /** [epoch, public key] the sender should use for this peer, or null (long-term key). */
    private static function peer_epoch_key($node) {
        $all = self::peer_epochs();
        $now = self::epoch_now();
        foreach ([$now, $now - 1] as $e) {
            if (!empty($all[$node][$e])) {
                $pk = base64_decode((string) $all[$node][$e], true);
                if (is_string($pk) && strlen($pk) === Tegatai_PQ::XWING_PK_BYTES) return [$e, $pk];
            }
        }
        return null;
    }

    /** Stores a daily key announced by a peer (only over v3). */
    private static function store_epoch(array $p, $node) {
        $e = (int) ($p['epoch'] ?? 0);
        $now = self::epoch_now();
        $pk = base64_decode((string) ($p['pk'] ?? ''), true);
        if ($e < $now - 1 || $e > $now + 1 || !is_string($pk) || strlen($pk) !== Tegatai_PQ::XWING_PK_BYTES) {
            return new WP_Error('invalid_payload', 'Invalid daily key.', ['status' => 400]);
        }
        $all = self::peer_epochs();
        $mine = isset($all[$node]) && is_array($all[$node]) ? $all[$node] : [];
        $mine[$e] = base64_encode($pk);
        foreach (array_keys($mine) as $k) {
            if ((int) $k < $now - 1) unset($mine[$k]);
        }
        $all[$node] = $mine;
        update_option('tegatai_hive_epoch_peers', $all, false);
        return rest_ensure_response(['success' => true, 'message' => 'Daily key stored.']);
    }

    /**
     * Rotates the own daily key and announces today's public key to every v3 peer that has not
     * confirmed it yet (hourly cron and "Send my status now").
     */
    public static function push_epoch() {
        $ops = self::get_options();
        if (empty($ops['enable_hive']) || self::pq_own_keys() === null) return;
        $seeds = self::epoch_seeds(true);
        $now = self::epoch_now();
        if (empty($seeds[$now])) return; // data folder not writable: no forward secrecy, long-term key stays in use
        try {
            $pk = Tegatai_PQ::xwing_public($seeds[$now]);
        } catch (\Throwable $e) {
            return;
        }
        $sent = get_option('tegatai_hive_epoch_sent', []);
        if (!is_array($sent)) $sent = [];
        $ssl_verify = isset($ops['ssl_verify']) ? (bool) $ops['ssl_verify'] : true;
        $payload = ['type' => 'epoch', 'epoch' => $now, 'pk' => base64_encode($pk)];
        foreach (self::get_peers($ops) as $node => $peer) {
            if (empty($peer['pq']) || (int) ($sent[$node] ?? 0) === $now) continue;
            $answer = self::read_answer(self::send_to_peer($peer, $payload, $ops, $ssl_verify, 5));
            if ($answer['ok']) $sent[$node] = $now;
        }
        update_option('tegatai_hive_epoch_sent', array_intersect_key($sent, self::get_peers($ops)), false);
    }

    /** Whether forward secrecy is active towards a peer (we hold a current daily key of it). */
    private static function has_peer_epoch($node) {
        return self::peer_epoch_key($node) !== null;
    }

    // --- Network overview (status reports, v3 only) ---

    const STATUS_WARNINGS = ['secrets_path', 'legacy_secrets', 'pq_selftest', 'no_recent_backup', 'core_update', 'plugin_updates', 'plugin_integrity', 'debug_display', 'hive_queue', 'bakkuappu_job', 'bakkuappu_vault', 'vulnerabilities'];

    /**
     * Status of the Bakkuappu backup plugin on this site, or null when it is not active.
     * Read only, no secrets and no paths: version, newest database / files backup (from the file
     * names in the vault), number and total size of the backups, key mode, schedule and the
     * result of the last job.
     */
    public static function bakkuappu_status() {
        // Bakkuappu 2.0.8+: its public interface
        if (class_exists('Tegatai_Bakkuappu') && Tegatai_Bakkuappu::available()) {
            $s = Tegatai_Bakkuappu::status();
            if (!$s) return null;
            return [
                'v' => (string) $s['version'], 'db' => (int) $s['last_db'], 'files' => (int) $s['last_files'],
                'count' => (int) $s['count'], 'size' => (int) $s['size'], 'mode' => (string) $s['mode'],
                'schedule' => (string) $s['schedule'], 'job' => (string) ($s['job']['status'] ?? ''), 'job_time' => (int) ($s['job']['time'] ?? 0),
            ];
        }
        if (!defined('BAKKUAPPU_VERSION') || !class_exists('Bakkuappu\\Storage\\VaultManager')) return null;
        $out = ['v' => (string) BAKKUAPPU_VERSION, 'db' => 0, 'files' => 0, 'count' => 0, 'size' => 0, 'mode' => '', 'schedule' => '', 'job' => '', 'job_time' => 0];
        try {
            $vault = (string) (new \Bakkuappu\Storage\VaultManager())->getVaultPath();
            if ($vault !== '' && is_dir($vault) && class_exists('Bakkuappu\\Storage\\BackupFile')) {
                foreach (glob($vault . DIRECTORY_SEPARATOR . '*.enc') ?: [] as $path) {
                    $info = \Bakkuappu\Storage\BackupFile::parse(basename($path));
                    if ($info === null) continue;
                    $out['count']++;
                    $out['size'] += (int) @filesize($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                    // Pre-restore snapshots and uploaded files are no regular backups
                    if (in_array($info['label'], ['prerestore', 'upload'], true)) continue;
                    if ($info['time'] > $out[$info['kind']]) $out[$info['kind']] = (int) $info['time'];
                }
            }
            if ($vault !== '' && class_exists('Bakkuappu\\Support\\JobLog')) {
                $job = \Bakkuappu\Support\JobLog::latest($vault);
                if (is_array($job)) {
                    $out['job'] = (string) ($job['status'] ?? '');
                    $out['job_time'] = (int) (!empty($job['finished']) ? $job['finished'] : ($job['started'] ?? 0));
                }
            }
            if (class_exists('Bakkuappu\\Crypt\\KeyRing')) {
                $ring = \Bakkuappu\Crypt\KeyRing::get();
                $out['mode'] = $ring->canBackup() ? (string) $ring->mode() : 'none';
            }
            if (class_exists('Bakkuappu\\Support\\Settings')) {
                $out['schedule'] = (string) (\Bakkuappu\Support\Settings::get()['schedule'] ?? '');
            }
        } catch (\Throwable $e) {
            // A broken Bakkuappu install must never break the status report
        }
        return $out;
    }

    /** Validates the Bakkuappu block of a received status report; null when it is missing. */
    private static function clean_bakkuappu($b) {
        if (!is_array($b)) return null;
        $v = (string) ($b['v'] ?? '');
        $pick = static function ($val, array $allowed) {
            $val = (string) $val;
            return in_array($val, $allowed, true) ? $val : '';
        };
        return [
            'v'        => preg_match('/^[0-9A-Za-z.+\-~]{1,32}$/', $v) ? $v : '',
            'db'       => max(0, (int) ($b['db'] ?? 0)),
            'files'    => max(0, (int) ($b['files'] ?? 0)),
            'count'    => max(0, min(1000000, (int) ($b['count'] ?? 0))),
            'size'     => max(0, (int) ($b['size'] ?? 0)),
            'mode'     => $pick($b['mode'] ?? '', ['pq', 'sealed', 'symmetric', 'none']),
            'schedule' => $pick($b['schedule'] ?? '', ['off', 'daily', 'weekly']),
            'job'      => $pick($b['job'] ?? '', ['done', 'error', 'aborted', 'running']),
            'job_time' => max(0, (int) ($b['job_time'] ?? 0)),
        ];
    }

    /**
     * Short status of this site for the other nodes: versions, last backup, active bans, pending
     * updates and warning codes. No personal data, no secrets, no file paths.
     */
    public static function collect_status() {
        $backup = 0;
        $format = '';
        if (class_exists('Tegatai_Backup')) {
            $list = Tegatai_Backup::get_backups();
            if ($list) {
                $backup = (int) $list[0]['mtime'];
                $fh = @fopen(trailingslashit(tegatai_data_dir('backups')) . $list[0]['name'], 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- reads the 4-byte format marker
                if ($fh) {
                    $magic = (string) fread($fh, 4); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                    fclose($fh); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    if (preg_match('/^TGB[0-9]$/', $magic)) $format = $magic;
                }
            }
        }
        $plugins = get_site_transient('update_plugins');
        $plugin_updates = (is_object($plugins) && !empty($plugins->response) && is_array($plugins->response)) ? count($plugins->response) : 0;
        $core = get_site_transient('update_core');
        $core_update = false;
        if (is_object($core) && !empty($core->updates) && is_array($core->updates)) {
            foreach ($core->updates as $u) {
                if (is_object($u) && ($u->response ?? '') === 'upgrade') { $core_update = true; break; }
            }
        }
        $integrity = get_option('tegatai_plugin_integrity_last', []);
        $queue = get_option('tegatai_hive_queue', []);
        $pq_hive = self::pq_own_keys() !== null;
        $pq_backup = class_exists('Tegatai_Backup') && Tegatai_Backup::pq_keys()['public'] !== '';
        $bkp = self::bakkuappu_status();

        $warn = [];
        if (tegatai_secrets_file() === '') $warn[] = 'secrets_path';
        if (function_exists('tegatai_legacy_db_secrets') && tegatai_legacy_db_secrets()) $warn[] = 'legacy_secrets';
        if (($pq_hive || $pq_backup) && !Tegatai_PQ::selftest_ok()) $warn[] = 'pq_selftest';
        // A recent Bakkuappu database backup counts as well (sites that back up with Bakkuappu only)
        $newest = max($backup, $bkp ? (int) $bkp['db'] : 0);
        if ($newest < time() - 8 * DAY_IN_SECONDS) $warn[] = 'no_recent_backup';
        if ($bkp && in_array($bkp['job'], ['error', 'aborted'], true)) $warn[] = 'bakkuappu_job';
        if (class_exists('Tegatai_Vuln_Check') && Tegatai_Vuln_Check::enabled() && Tegatai_Vuln_Check::results()['items']) $warn[] = 'vulnerabilities';
        // Result of the last web check of the vault (Server tab); no HTTP request from here
        $vault_check = get_transient('tegatai_companion_check');
        if ($bkp && is_array($vault_check) && ($vault_check['Bakkuappu'] ?? '') === 'open') $warn[] = 'bakkuappu_vault';
        if ($core_update) $warn[] = 'core_update';
        if ($plugin_updates) $warn[] = 'plugin_updates';
        if (is_array($integrity) && !empty($integrity['issues'])) $warn[] = 'plugin_integrity';
        if (defined('WP_DEBUG') && WP_DEBUG && (!defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY)) $warn[] = 'debug_display';
        // Every ban is queued once per peer, so the queue length alone says nothing. Only messages
        // that could not be delivered for over two hours (at least one failed retry) count.
        if (is_array($queue)) {
            $stuck = array_filter($queue, static function ($i) {
                return is_array($i) && !empty($i['queued_at']) && (int) $i['queued_at'] < time() - 2 * HOUR_IN_SECONDS;
            });
            if ($stuck) $warn[] = 'hive_queue';
        }

        return [
            'type'           => 'status',
            'tegatai'        => TEGATAI_VERSION,
            'wp'             => (string) get_bloginfo('version'),
            'php'            => PHP_VERSION,
            'backup'         => $backup,
            'backup_format'  => $format,
            'bans'           => class_exists('Tegatai_Bans') ? count(Tegatai_Bans::active()) : 0,
            'plugin_updates' => $plugin_updates,
            'pq_hive'        => $pq_hive,
            'pq_backup'      => $pq_backup,
            'fs'             => !empty(self::epoch_seeds()[self::epoch_now()]),
            // Current chain values at the recent daily log anchors: peers keep them and notice if
            // the log history is rewritten later (tamper-evident log)
            'log'            => class_exists('Tegatai_Log_Chain') ? Tegatai_Log_Chain::chain_at(Tegatai_Log_Chain::recent_anchor_ids(7)) : [],
            'bakkuappu'      => $bkp,
            'warnings'       => $warn,
        ];
    }

    /** Validates a received status report field by field and stores it (one entry per node). */
    private static function store_status(array $p, array $peer, $node) {
        // At most one report per node and minute
        if (!tegatai_claim_nonce('tegatai_hive_status_rx_' . md5($node), 50)) {
            return new WP_Error('rate_limited', 'Status report already received in the last minute.', ['status' => 429]);
        }
        $ver = static function ($v) {
            $v = (string) $v;
            return preg_match('/^[0-9A-Za-z.+\-~ ]{1,32}$/', $v) ? $v : '';
        };
        $warn = array_values(array_intersect(array_map('strval', (array) ($p['warnings'] ?? [])), self::STATUS_WARNINGS));
        $clean = [
            'tegatai'        => $ver($p['tegatai'] ?? ''),
            'wp'             => $ver($p['wp'] ?? ''),
            'php'            => $ver($p['php'] ?? ''),
            'backup'         => max(0, (int) ($p['backup'] ?? 0)),
            'backup_format'  => preg_match('/^TGB[0-9]$/', (string) ($p['backup_format'] ?? '')) ? (string) $p['backup_format'] : '',
            'bans'           => max(0, min(1000000, (int) ($p['bans'] ?? 0))),
            'plugin_updates' => max(0, min(10000, (int) ($p['plugin_updates'] ?? 0))),
            'pq_hive'        => !empty($p['pq_hive']),
            'pq_backup'      => !empty($p['pq_backup']),
            'fs'             => !empty($p['fs']),
            'bakkuappu'      => self::clean_bakkuappu($p['bakkuappu'] ?? null),
            'warnings'       => $warn,
        ];
        $all = get_option('tegatai_hive_status', []);
        if (!is_array($all)) $all = [];
        $prev = isset($all[$node]) && is_array($all[$node]) ? $all[$node] : [];

        // Log anchors: compare with the values this node reported before
        $log = [];
        foreach ((array) ($p['log'] ?? []) as $id => $hash) {
            if ((int) $id > 0 && is_string($hash) && preg_match('/^[0-9a-f]{64}$/', $hash) && count($log) < 14) $log[(int) $id] = $hash;
        }
        $seen = isset($prev['log_seen']) && is_array($prev['log_seen']) ? $prev['log_seen'] : [];
        $log_alert = (int) ($prev['log_alert'] ?? 0);
        $log_reset = (int) ($prev['log_reset'] ?? 0);
        if ($log && $seen && max(array_keys($log)) < max(array_keys($seen))) {
            // Ids went back: the log on that node was cleared ("Clear Logs" is itself logged there)
            $seen = [];
            $log_reset = time();
        }
        foreach ($log as $id => $hash) {
            if (isset($seen[$id]) && !hash_equals($seen[$id], $hash)) $log_alert = time();
            $seen[$id] = $hash;
        }
        krsort($seen);
        $seen = array_slice($seen, 0, 30, true);

        $all[$node] = ['url' => $peer['url'], 'received' => time(), 'data' => $clean, 'log_seen' => $seen, 'log_alert' => $log_alert, 'log_reset' => $log_reset];
        update_option('tegatai_hive_status', $all, false);
        return rest_ensure_response(['success' => true, 'message' => 'Status stored.']);
    }

    /**
     * Sends this site's status to every post-quantum peer (hourly cron and "Send my status now").
     * Only v3 peers get it: the report is signed and encrypted end to end.
     */
    public static function push_status() {
        $ops = self::get_options();
        if (empty($ops['enable_hive']) || (isset($ops['share_status']) && empty($ops['share_status']))) return [];
        if (self::pq_own_keys() === null) return [];
        $ssl_verify = isset($ops['ssl_verify']) ? (bool) $ops['ssl_verify'] : true;
        $status = self::collect_status();
        $results = [];
        foreach (self::get_peers($ops) as $node => $peer) {
            if (empty($peer['pq'])) continue;
            $answer = self::read_answer(self::send_to_peer($peer, $status, $ops, $ssl_verify, 5));
            $results[$node] = ['url' => $peer['url'], 'ok' => $answer['ok'], 'msg' => $answer['ok'] ? '' : $answer['msg']];
        }
        update_option('tegatai_hive_status_push', ['time' => time(), 'results' => $results], false);
        return $results;
    }

    /** Human-readable label of a status warning code. */
    private static function warning_label($code) {
        $labels = [
            'secrets_path'     => __('no secrets path', 'tegatai-secure'),
            'legacy_secrets'   => __('secrets in the database', 'tegatai-secure'),
            'pq_selftest'      => __('post-quantum self test failed', 'tegatai-secure'),
            'no_recent_backup' => __('no backup for 8 days', 'tegatai-secure'),
            'core_update'      => __('WordPress update', 'tegatai-secure'),
            'plugin_updates'   => __('plugin updates', 'tegatai-secure'),
            'plugin_integrity' => __('changed plugin files', 'tegatai-secure'),
            'debug_display'    => __('debug output visible', 'tegatai-secure'),
            'hive_queue'       => __('Hive messages undelivered for over 2 hours', 'tegatai-secure'),
            'bakkuappu_job'    => __('last Bakkuappu job failed', 'tegatai-secure'),
            'bakkuappu_vault'  => __('Bakkuappu vault reachable from the web', 'tegatai-secure'),
            'vulnerabilities'  => __('known vulnerabilities in installed software', 'tegatai-secure'),
        ];
        return $labels[$code] ?? $code;
    }

    /** Short date for the overview table, the full date as tooltip (escaped HTML). */
    private static function short_date($t) {
        $t = (int) $t;
        if (!$t) return '–';
        /* translators: short date and time in the Hive network overview (PHP date format) */
        $fmt = _x('m-d H:i', 'short date', 'tegatai-secure');
        return '<span title="' . esc_attr(date_i18n('Y-m-d H:i', $t)) . '">' . esc_html(date_i18n($fmt, $t)) . '</span>';
    }

    /** Cell of the Bakkuappu column (escaped HTML). */
    private static function render_bakkuappu_cell($b) {
        if (!is_array($b) || ($b['v'] ?? '') === '') return '–';
        // Line 1: version, key mode, number / size of the backups, schedule
        $top = '<code>' . esc_html($b['v']) . '</code>';
        if ($b['mode'] === 'pq') $top .= ' <span title="' . esc_attr__('post-quantum backup key', 'tegatai-secure') . '">⚛️</span>';
        elseif ($b['mode'] === 'none') $top .= ' <span style="color:#b91c1c;">' . esc_html__('no key', 'tegatai-secure') . '</span>';
        $meta = [];
        if ($b['count']) $meta[] = '<span title="' . esc_attr(sprintf(/* translators: 1: number of backups, 2: total size */ __('%1$d files, %2$s', 'tegatai-secure'), (int) $b['count'], size_format((int) $b['size']))) . '">' . (int) $b['count'] . ' · ' . esc_html(size_format((int) $b['size'])) . '</span>';
        $sched = ['off' => __('no schedule', 'tegatai-secure'), 'daily' => __('daily', 'tegatai-secure'), 'weekly' => __('weekly', 'tegatai-secure')];
        if (isset($sched[$b['schedule']])) $meta[] = esc_html($sched[$b['schedule']]);
        if ($meta) $top .= ' <span class="teg-muted">' . implode(' · ', $meta) . '</span>';
        // Line 2: newest database and files backup (red when older than 8 days)
        $old = time() - 8 * DAY_IN_SECONDS;
        $parts = [];
        foreach (['db' => __('DB', 'tegatai-secure'), 'files' => __('Files', 'tegatai-secure')] as $k => $label) {
            $t = (int) $b[$k];
            $parts[] = '<span' . ($t && $t < $old ? ' style="color:#b91c1c;"' : '') . '>' . esc_html($label) . ' ' . self::short_date($t) . '</span>';
        }
        $lines = [$top, implode(' <span class="teg-muted">·</span> ', $parts)];
        if ($b['job'] === 'error' || $b['job'] === 'aborted') {
            /* translators: %s: date and time */
            $msg = $b['job'] === 'error' ? __('last job failed (%s)', 'tegatai-secure') : __('last job aborted (%s)', 'tegatai-secure');
            $lines[] = '<strong style="color:#b91c1c;">' . sprintf(esc_html($msg), self::short_date($b['job_time'])) . '</strong>';
        } elseif ($b['job'] === 'running') {
            $lines[] = '<span style="color:#1d4ed8;">' . esc_html__('job running', 'tegatai-secure') . '</span>';
        }
        return implode('<br>', $lines);
    }

    /** Table of all nodes (this site first) for the Hive page. */
    private static function render_overview($ops) {
        $peers = self::get_peers($ops);
        $stored = get_option('tegatai_hive_status', []);
        if (!is_array($stored)) $stored = [];
        $rows = [['url' => home_url(), 'received' => time(), 'data' => self::collect_status(), 'self' => true]];
        foreach ($peers as $node => $peer) {
            if (empty($peer['pq'])) continue;
            $rows[] = isset($stored[$node]) && is_array($stored[$node]) ? $stored[$node] : ['url' => $peer['url'], 'received' => 0, 'data' => null];
        }
        $push = get_option('tegatai_hive_status_push', []);
        $failed = [];
        if (is_array($push) && !empty($push['results'])) {
            foreach ($push['results'] as $r) {
                if (empty($r['ok'])) $failed[] = $r['url'] . ': ' . $r['msg'];
            }
        }

        echo '<div class="teg-card" style="margin-top:20px;">';
        echo '<h3><span class="dashicons dashicons-chart-bar"></span> ' . esc_html__('Network Overview', 'tegatai-secure') . '</h3>';
        echo '<p class="teg-switch-desc">' . esc_html__('Every node with a post-quantum key sends a short status to its v3 peers once an hour (signed and encrypted): versions, last backup, active bans, pending updates and warnings. No personal data, secrets or paths. Nodes need Tegatai 2.3.1 or newer, the Bakkuappu column 2.3.3 or newer.', 'tegatai-secure') . '</p>';
        if (is_array($push) && !empty($push['time'])) {
            echo '<p class="teg-switch-desc">' . esc_html(sprintf(/* translators: %s: time span, e.g. "5 mins" */ __('Own status last sent %s ago.', 'tegatai-secure'), human_time_diff((int) $push['time']))) . '</p>';
        }
        if ($failed) {
            echo '<details style="margin:6px 0 10px; font-size:12px; color:#b45309;"><summary>' . esc_html(sprintf(/* translators: %d: number of nodes */ __('%d node(s) did not accept the last report', 'tegatai-secure'), count($failed))) . '</summary>';
            foreach ($failed as $f) echo '<div style="font-family:monospace; font-size:11px; word-break:break-all;">' . esc_html($f) . '</div>';
            echo '</details>';
        }
        // Columns: key => label. Every column except the node can be hidden (remembered per browser, js/subpages.js).
        $cols = [
            'report'   => __('Report', 'tegatai-secure'),
            'tegatai'  => 'Tegatai',
            'wp'       => 'WordPress',
            'php'      => 'PHP',
            'backup'   => __('Last backup', 'tegatai-secure'),
            'bans'     => __('Bans', 'tegatai-secure'),
            'pq'       => 'PQ',
            'fs'       => 'FS',
            'log'      => __('Log', 'tegatai-secure'),
            'bakkuappu' => 'Bakkuappu',
            'warnings' => __('Warnings', 'tegatai-secure'),
        ];
        echo '<div class="teg-table" style="overflow-x:auto;"><table class="widefat striped teg-hive-table" id="teg-hive-overview" data-label-hide="' . esc_attr__('Hide', 'tegatai-secure') . '" data-label-show="' . esc_attr__('Show', 'tegatai-secure') . '" data-label-hidden="' . esc_attr__('hidden', 'tegatai-secure') . '"><thead><tr><th>' . esc_html__('Node', 'tegatai-secure') . '</th>';
        foreach ($cols as $key => $label) {
            // Small eye icon instead of a text button keeps the header narrow; the label is in title / aria-label
            echo '<th data-col="' . esc_attr($key) . '"><span class="teg-col-head">' . esc_html($label) . '<button type="button" class="teg-col-toggle" data-col="' . esc_attr($key) . '" title="' . esc_attr__('Hide', 'tegatai-secure') . '" aria-label="' . esc_attr(sprintf(/* translators: %s: column name */ __('Hide column %s', 'tegatai-secure'), $label)) . '"><span class="dashicons dashicons-visibility" aria-hidden="true"></span></button></span></th>';
        }
        echo '</tr></thead><tbody>';
        $own_head = class_exists('Tegatai_Log_Chain') ? Tegatai_Log_Chain::head() : null;
        foreach ($rows as $row) {
            $d = $row['data'];
            $node = self::normalize_node((string) $row['url']);
            $host = wp_parse_url((string) $row['url'], PHP_URL_HOST);
            echo '<tr><td class="teg-node"><strong>' . esc_html($host ? $host : (string) $row['url']) . '</strong>' . (!empty($row['self']) ? '<br><span class="teg-muted">' . esc_html__('this site', 'tegatai-secure') . '</span>' : '') . '</td>';
            if (!is_array($d)) {
                foreach ($cols as $key => $label) {
                    echo '<td data-col="' . esc_attr($key) . '"' . ($key === 'report' ? ' style="color:#6b7280;"' : '') . '>' . ($key === 'report' ? esc_html__('no report yet', 'tegatai-secure') : '') . '</td>';
                }
                echo '</tr>';
                continue;
            }
            $age = time() - (int) $row['received'];
            $stale = empty($row['self']) && $age > 3 * HOUR_IN_SECONDS;
            echo '<td data-col="report"' . ($stale ? ' style="color:#b45309; font-weight:bold;"' : '') . '>' . (!empty($row['self']) ? esc_html__('now', 'tegatai-secure') : esc_html(sprintf(/* translators: %s: time span */ __('%s ago', 'tegatai-secure'), human_time_diff((int) $row['received'])))) . '</td>';
            echo '<td data-col="tegatai"><code>' . esc_html($d['tegatai']) . '</code></td><td data-col="wp"><code>' . esc_html($d['wp']) . '</code></td><td data-col="php"><code>' . esc_html($d['php']) . '</code></td>';
            $b = (int) $d['backup'];
            echo '<td data-col="backup"' . ($b < time() - 8 * DAY_IN_SECONDS ? ' style="color:#b91c1c;"' : '') . '>' . ($b ? self::short_date($b) . ($d['backup_format'] !== '' ? ' <code>' . esc_html($d['backup_format']) . '</code>' : '') : '–') . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- short_date() escapes
            echo '<td data-col="bans">' . (int) $d['bans'] . '</td>';
            echo '<td data-col="pq">' . ($d['pq_hive'] ? '⚛️' : '–') . (!empty($d['pq_backup']) ? ' 💾' : '') . '</td>';
            // Forward secrecy: own daily key (this site) or a current daily key of that peer
            $fs = !empty($row['self']) ? !empty($d['fs']) : self::has_peer_epoch($node);
            echo '<td data-col="fs">' . ($fs ? '<span style="color:#15803d;" title="' . esc_attr__('Daily key active (forward secrecy)', 'tegatai-secure') . '">✓</span>' : '–') . '</td>';
            echo '<td data-col="log">';
            if (!empty($row['self'])) {
                echo $own_head ? '<code style="font-size:11px;">#' . (int) $own_head['id'] . '</code>' : '–';
            } elseif (!empty($row['log_alert']) && (int) $row['log_alert'] > time() - 14 * DAY_IN_SECONDS) {
                echo '<strong style="color:#b91c1c;">' . esc_html(sprintf(/* translators: %s: date */ __('history changed (%s)', 'tegatai-secure'), date_i18n('Y-m-d H:i', (int) $row['log_alert']))) . '</strong>';
            } elseif (!empty($row['log_reset']) && (int) $row['log_reset'] > time() - 7 * DAY_IN_SECONDS) {
                echo '<span style="color:#b45309;">' . esc_html(sprintf(/* translators: %s: date */ __('cleared (%s)', 'tegatai-secure'), date_i18n('Y-m-d', (int) $row['log_reset']))) . '</span>';
            } else {
                echo !empty($row['log_seen']) ? '<span style="color:#15803d;">✓ ' . count($row['log_seen']) . '</span>' : '–';
            }
            echo '</td>';
            echo '<td data-col="bakkuappu">' . self::render_bakkuappu_cell($d['bakkuappu'] ?? null) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in render_bakkuappu_cell()
            echo '<td data-col="warnings" class="teg-wrap">';
            if (!$d['warnings']) {
                echo '<span style="color:#15803d;">✓</span>';
            } else {
                $labels = [];
                foreach ($d['warnings'] as $w) {
                    $labels[] = ($w === 'plugin_updates' && $d['plugin_updates']) ? self::warning_label($w) . ' (' . (int) $d['plugin_updates'] . ')' : self::warning_label($w);
                }
                echo '<span style="color:#b45309;">' . esc_html(implode(', ', $labels)) . '</span>';
            }
            echo '</td></tr>';
        }
        echo '</tbody></table></div>';
        echo '<p class="teg-switch-desc" style="margin-top:8px;">⚛️ ' . esc_html__('post-quantum Hive key', 'tegatai-secure') . ' · 💾 ' . esc_html__('post-quantum backup key', 'tegatai-secure') . ' · FS: ' . esc_html__('daily keys (forward secrecy)', 'tegatai-secure') . ' · ' . esc_html__('Log: confirmed daily anchors of the tamper-evident log', 'tegatai-secure') . '</p>';
        echo '<form method="post" style="margin-top:10px;">';
        wp_nonce_field('tegatai_hive_status_now', 'tegatai_hive_status_nonce');
        echo '<button type="submit" class="button button-secondary" name="tegatai_hive_status_now" value="1">' . esc_html__('Send my status now', 'tegatai-secure') . '</button>';
        echo '</form></div>';
    }

    // --- Outbound ---

    /**
     * Fired via do_action('tegatai_ip_banned', $ip, $reason, $level) by the firewall and login traps.
     * Never blocks the current request: payloads are queued and sent by a cron worker.
     */
    public function broadcast_ban($ip, $reason = 'Malicious Activity', $level = 'critical') {
        $ops = self::get_options();
        if (empty($ops['enable_hive'])) return;
        if (self::is_protected_ip($ip, $ops)) return;

        $peers = self::get_peers($ops);
        if (empty($peers)) return;

        // One broadcast per IP and hour, repeated hits of the same attacker are not re-sent.
        if (!tegatai_claim_nonce('tegatai_hive_out_' . md5($ip), HOUR_IN_SECONDS)) return;

        $queue = get_option('tegatai_hive_queue', []);
        if (!is_array($queue)) $queue = [];
        foreach ($peers as $key => $peer) {
            $queue[] = [
                'peer' => $key,
                'url' => self::endpoint_url($peer['url']),
                'payload' => ['ip' => $ip, 'reason' => (string)$reason, 'level' => (string)$level],
                'retries' => 0,
                'queued_at' => time(),
            ];
        }
        update_option('tegatai_hive_queue', array_slice($queue, -500), false);

        if (!wp_next_scheduled('tegatai_hive_flush')) {
            wp_schedule_single_event(time(), 'tegatai_hive_flush');
        }
    }

    /**
     * Sends a payload to a peer: post-quantum hybrid when the peer has pq keys (v3), Ed25519 +
     * encryption when it has an Ed25519 key (v2), otherwise HMAC (v1). With "post-quantum only"
     * peers without pq keys are not contacted. Returns the HTTP response or a WP_Error.
     */
    private static function send_to_peer(array $peer, array $payload, $ops, $ssl_verify, $timeout) {
        $url = self::endpoint_url($peer['url']);
        if (!empty($peer['pq'])) {
            $own = self::pq_own_keys();
            if ($own === null) return new WP_Error('no_key', __('This node has no post-quantum Hive key yet (see the Hive screen).', 'tegatai-secure'));
            return self::send_v3($url, $peer, $payload, $own, $ssl_verify, $timeout);
        }
        if (!empty($ops['pq_only'])) {
            return new WP_Error('no_key', __('Post-quantum only is on, but this peer has no post-quantum key.', 'tegatai-secure'));
        }
        if (!empty($peer['pubkey'])) {
            $sk = self::own_secret_key();
            if ($sk === '') return new WP_Error('no_key', __('This node has no Hive key yet (see the Hive screen).', 'tegatai-secure'));
            return self::send_v2($url, $peer, $payload, $sk, $ssl_verify, $timeout);
        }
        $secret = self::secret_for_peer($peer, $ops);
        if (empty($secret)) return new WP_Error('no_secret', __('No secret configured for this peer', 'tegatai-secure'));
        return self::send_signed($url, $payload, $secret, $ssl_verify, $timeout, $peer['url']);
    }

    /**
     * Hive endpoint of a peer. The plain REST form (?rest_route=) works on every WordPress site,
     * also when /wp-json/ is renamed (WP Masking), blocked by server rules or taken over by
     * maintenance or caching plugins. Only the route is in the URL; the message itself is in
     * the POST body, signed and (v2) encrypted, and the connection uses HTTPS.
     */
    public static function endpoint_url($peer_url) {
        return untrailingslashit((string) $peer_url) . '/?rest_route=/tegatai/v1/hive/receive';
    }

    /**
     * Interprets a peer's answer. Only a JSON answer of the Hive endpoint counts:
     * a plain HTTP 200 (e.g. a redirect target, a cached page or a proxy) is not a delivery.
     * Returns ['ok' => bool, 'final' => bool (do not retry), 'msg' => string].
     */
    private static function read_answer($response) {
        if (is_wp_error($response)) return ['ok' => false, 'final' => false, 'msg' => $response->get_error_message()];
        $code = (int) wp_remote_retrieve_response_code($response);
        if ($code >= 300 && $code < 400) {
            $loc = (string) wp_remote_retrieve_header($response, 'location');
            return ['ok' => false, 'final' => false, 'msg' => sprintf('HTTP %d redirect to %s - the Hive endpoint must answer directly (check the peer URL, www/https and server rules)', $code, $loc !== '' ? $loc : '?')];
        }
        $json = json_decode((string) wp_remote_retrieve_body($response), true);
        if (!is_array($json)) {
            return ['ok' => false, 'final' => false, 'msg' => sprintf('HTTP %d, but no answer from the Tegatai Hive endpoint (Tegatai 2.0 not active there, cache or proxy in between?)', $code)];
        }
        if ($code === 200 && !empty($json['success'])) {
            return ['ok' => true, 'final' => true, 'msg' => (string) ($json['message'] ?? 'OK')];
        }
        // A real refusal of the endpoint (signature, protected IP, duplicate …): retrying does not help
        $final = isset($json['code']) && in_array($code, [400, 403, 429], true);
        return ['ok' => false, 'final' => $final, 'msg' => sprintf('HTTP %d %s', $code, sanitize_text_field((string) ($json['message'] ?? '')))];
    }

    private static function send_v2($url, array $peer, array $payload, $sk, $ssl_verify, $timeout) {
        $nonce = random_bytes(SODIUM_CRYPTO_BOX_NONCEBYTES);
        $kp = sodium_crypto_box_keypair_from_secretkey_and_publickey(
            sodium_crypto_sign_ed25519_sk_to_curve25519($sk),
            sodium_crypto_sign_ed25519_pk_to_curve25519($peer['pubkey'])
        );
        $box = sodium_crypto_box(wp_json_encode($payload), $nonce, $kp);
        sodium_memzero($kp);

        $body = wp_json_encode([
            'v'         => 2,
            'node'      => home_url(),
            'to'        => $peer['url'],
            'timestamp' => time(),
            'req_id'    => bin2hex(random_bytes(16)),
            'nonce'     => base64_encode($nonce),
            'box'       => base64_encode($box),
        ]);

        return wp_remote_post($url, [
            'blocking' => true,
            'redirection' => 0, // a redirect turns the POST into a GET on another page; never follow it
            'timeout' => $timeout,
            'sslverify' => $ssl_verify,
            'headers' => [
                'X-Tegatai-Signature' => 'ed25519:' . base64_encode(sodium_crypto_sign_detached($body, $sk)),
                'X-Tegatai-Node' => home_url(),
                'X-Tegatai-Version' => '2',
                'Content-Type' => 'application/json; charset=utf-8'
            ],
            'body' => $body
        ]);
    }

    private static function send_v3($url, array $peer, array $payload, array $own, $ssl_verify, $timeout) {
        try {
            // Daily key of the peer (forward secrecy) when known, otherwise its long-term key
            $epoch = self::peer_epoch_key(self::normalize_node($peer['url']));
            $e = Tegatai_PQ::xwing_encaps($epoch ? $epoch[1] : $peer['pq']['xwing']);
            $key = self::pq_box_key($e['key']);
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
            $box = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(wp_json_encode($payload), self::PQ_CTX . $e['ct'], $nonce, $key);
            sodium_memzero($key);

            $msg = wp_json_encode([
                'v'         => 3,
                'node'      => home_url(),
                'to'        => $peer['url'],
                'timestamp' => time(),
                'req_id'    => bin2hex(random_bytes(16)),
                'epoch'     => $epoch ? $epoch[0] : null,
                'kem'       => base64_encode($e['ct']),
                'nonce'     => base64_encode($nonce),
                'box'       => base64_encode($box),
            ]);
            // Signatures go into the body: an ML-DSA-65 signature (3309 bytes) is too large for a header
            $body = wp_json_encode([
                'v'           => 3,
                'msg'         => $msg,
                'sig_ed25519' => base64_encode(sodium_crypto_sign_detached(self::PQ_CTX . "\0" . $msg, $own['ed_sk'])),
                'sig_mldsa65' => base64_encode(Tegatai_PQ::mldsa_sign($own['mldsa'], $msg, self::PQ_CTX)),
            ]);
        } catch (\Throwable $ex) {
            return new WP_Error('pq', $ex->getMessage());
        }

        return wp_remote_post($url, [
            'blocking' => true,
            'redirection' => 0, // a redirect turns the POST into a GET on another page; never follow it
            'timeout' => $timeout,
            'sslverify' => $ssl_verify,
            'headers' => [
                'X-Tegatai-Signature' => 'pq-hybrid',
                'X-Tegatai-Node' => home_url(),
                'X-Tegatai-Version' => '3',
                'Content-Type' => 'application/json; charset=utf-8'
            ],
            'body' => $body
        ]);
    }

    private static function send_signed($url, array $payload, $secret, $ssl_verify, $timeout, $to = '') {
        $payload['node'] = home_url();
        if ($to !== '') $payload['to'] = $to; // recipient is signed too (ignored by nodes before 2.0)
        $payload['timestamp'] = time();
        $payload['req_id'] = bin2hex(random_bytes(16));
        $json_payload = wp_json_encode($payload);

        return wp_remote_post($url, [
            'blocking' => true,
            'redirection' => 0, // a redirect turns the POST into a GET on another page; never follow it
            'timeout' => $timeout,
            'sslverify' => $ssl_verify,
            'headers' => [
                'X-Tegatai-Signature' => hash_hmac('sha256', $json_payload, $secret),
                'X-Tegatai-Node' => home_url(),
                'Content-Type' => 'application/json; charset=utf-8'
            ],
            'body' => $json_payload
        ]);
    }

    public function process_retry_queue() {
        $queue = get_option('tegatai_hive_queue', []);
        if (empty($queue) || !is_array($queue)) return;

        $ops = self::get_options();
        $peers = self::get_peers($ops);
        $ssl_verify = isset($ops['ssl_verify']) ? (bool) $ops['ssl_verify'] : true;
        $new_queue = [];

        foreach ($queue as $item) {
            // Garbage Collection: drop entries older than 24 hours or after too many attempts
            $queued_at = isset($item['queued_at']) ? intval($item['queued_at']) : 0;
            $retries = isset($item['retries']) ? (int)$item['retries'] : 0;
            if (($queued_at > 0 && time() - $queued_at > DAY_IN_SECONDS) || $retries >= self::MAX_RETRIES) {
                if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('HIVE-GC', "Dropped queue item for " . $item['url'] . " after $retries attempts.");
                continue;
            }

            // Peers removed from the list are not contacted any more
            $peer = isset($item['peer'], $peers[$item['peer']]) ? $peers[$item['peer']] : null;
            if (!$peer || empty($item['payload']) || !is_array($item['payload'])) continue;

            $payload = array_intersect_key($item['payload'], array_flip(['ip', 'reason', 'level']));
            $response = self::send_to_peer($peer, $payload, $ops, $ssl_verify, 5);
            if (is_wp_error($response) && in_array($response->get_error_code(), ['no_key', 'no_secret'], true)) {
                if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('HIVE-QUEUE', "Dropped payload for {$peer['url']}: " . $response->get_error_message());
                continue;
            }
            $answer = self::read_answer($response);

            if ($answer['ok']) {
                if ($retries > 0 && class_exists('Tegatai_Logger')) {
                    Tegatai_Logger::log('HIVE-RETRY', "Successfully delivered delayed payload to " . $item['url']);
                }
                continue;
            }
            // Refused by the peer's Hive endpoint (protected IP, duplicate, signature): retrying would not help.
            if ($answer['final']) {
                if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('HIVE-QUEUE', "Peer {$item['url']} refused the payload: {$answer['msg']}");
                continue;
            }

            $item['retries'] = $retries + 1;
            $new_queue[] = $item;
            if (class_exists('Tegatai_Logger')) {
                Tegatai_Logger::log('HIVE-QUEUE', "Failed to deliver to {$item['url']} ({$answer['msg']}). Will retry.");
            }
        }

        if (empty($new_queue)) {
            delete_option('tegatai_hive_queue');
        } else {
            update_option('tegatai_hive_queue', $new_queue, false);
        }
    }

    public function ajax_test_connection() {
        if (ob_get_length()) { ob_clean(); }
        if (!current_user_can('manage_options')) wp_die('Access Denied');
        check_ajax_referer('tegatai_hive_test_nonce', 'security');

        $ops = self::get_options();
        $peers = self::get_peers($ops);

        if (empty($ops['enable_hive']) || empty($peers)) {
            if (ob_get_length()) { ob_clean(); }
            wp_send_json_error(__('Hive network is disabled or missing configuration.', 'tegatai-secure'));
        }

        $ssl_verify = isset($ops['ssl_verify']) ? (bool) $ops['ssl_verify'] : true;
        $results = [];

        foreach ($peers as $peer) {
            $response = self::send_to_peer($peer, [
                'ip' => '127.0.0.1',
                'reason' => 'Connection Test',
                'level' => 'low',
                'is_test' => true,
            ], $ops, $ssl_verify, 5);

            // Success only when the peer's Hive endpoint itself confirms the verified message
            $answer = self::read_answer($response);
            if ($answer['ok']) {
                if (!empty($peer['pq'])) {
                    $msg = __('OK - post-quantum v3: Ed25519 + ML-DSA-65 verified, X-Wing encrypted', 'tegatai-secure');
                } elseif (!empty($peer['pubkey'])) {
                    $msg = __('OK - Ed25519 verified, encrypted', 'tegatai-secure');
                } else {
                    $msg = __('OK - HMAC Verified', 'tegatai-secure');
                }
                $results[] = ['url' => $peer['url'], 'status' => 'success', 'msg' => $msg];
            } else {
                $results[] = ['url' => $peer['url'], 'status' => 'error', 'msg' => $answer['msg']];
            }
        }

        if (ob_get_length()) { ob_clean(); }
        wp_send_json_success($results);
    }

    public function ajax_sudo_hive() {
        if (ob_get_length()) { ob_clean(); }
        if (!current_user_can('manage_options')) wp_die('Access Denied');
        check_ajax_referer('tegatai_hive_sudo_nonce', 'security');

        if (!defined('TEGATAI_SUDO_PIN')) {
             wp_send_json_error('SUDO_NOT_CONFIGURED');
        }

        $pin = isset($_POST['pin']) ? sanitize_text_field(wp_unslash($_POST['pin'])) : '';
        if (!password_verify($pin, TEGATAI_SUDO_PIN)) {
             wp_send_json_error('INVALID_PIN');
        }

        $mode = isset($_POST['mode']) ? sanitize_text_field(wp_unslash($_POST['mode'])) : 'reveal';
        
        // "generate" only creates a value to copy into the secrets file; secrets are never stored in the database.
        if ($mode === 'generate') {
            $key = 'tg_hmac_' . bin2hex(random_bytes(32));
        } else {
            $key = tegatai_secret('TEGATAI_HIVE_SECRET');
        }

        wp_send_json_success(['key' => $key]);
    }

    public function register_page() {
        add_submenu_page('tegatai-Secure', __('The Hive', 'tegatai-secure'), __('The Hive', 'tegatai-secure'), 'manage_options', 'tegatai-hive', [$this, 'render_page']);
    }

    public function render_page() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Access Denied', 'tegatai-secure'));

        if (isset($_POST['tegatai_hive_status_now'], $_POST['tegatai_hive_status_nonce']) && wp_verify_nonce(sanitize_key(wp_unslash($_POST['tegatai_hive_status_nonce'])), 'tegatai_hive_status_now')) {
            self::push_epoch();
            $sent = self::push_status();
            $ok = count(array_filter($sent, function ($r) { return !empty($r['ok']); }));
            echo '<div class="notice notice-' . ($ok === count($sent) ? 'success' : 'warning') . ' is-dismissible" style="margin-top:20px;"><p>' . esc_html(sprintf(/* translators: 1: accepted reports, 2: post-quantum peers */ __('Status sent: %1$d of %2$d post-quantum peers accepted it.', 'tegatai-secure'), $ok, count($sent))) . '</p></div>';
        }

        if (isset($_POST['tegatai_hive_nonce']) && wp_verify_nonce(sanitize_key(wp_unslash($_POST['tegatai_hive_nonce'])), 'save_hive_settings')) {
            $current_ops = get_option('tegatai_hive_options', []);
            $ops = [
                'enable_hive' => isset($_POST['enable_hive']) ? 1 : 0,
                'ssl_verify' => isset($_POST['ssl_verify']) ? 1 : 0,
                'node_urls' => sanitize_textarea_field(wp_unslash($_POST['node_urls'] ?? '')),
                'strict_peers' => isset($_POST['strict_peers']) ? 1 : 0,
                'pq_only' => isset($_POST['pq_only']) ? 1 : 0,
                'share_status' => isset($_POST['share_status']) ? 1 : 0,
                'ban_ttl_hours' => max(1, min(720, absint(wp_unslash($_POST['ban_ttl_hours'] ?? 24)))),
                'protected_ips' => sanitize_textarea_field(wp_unslash($_POST['protected_ips'] ?? '')),
            ];
            // A shared secret saved by an older version stays until it is moved to the secrets file (then it is deleted).
            if (is_array($current_ops) && !empty($current_ops['shared_secret'])) $ops['shared_secret'] = $current_ops['shared_secret'];
            update_option('tegatai_hive_options', $ops);
            echo '<div class="notice notice-success is-dismissible" style="margin-top:20px;"><p>' . esc_html__('Hive network settings updated successfully.', 'tegatai-secure') . '</p></div>';
        }

        $ops = array_merge(['enable_hive' => 0, 'ssl_verify' => 1, 'shared_secret' => '', 'node_urls' => '', 'strict_peers' => 0, 'pq_only' => 0, 'share_status' => 1, 'ban_ttl_hours' => 24, 'protected_ips' => ''], self::get_options());
        $active_bans = array_filter(Tegatai_Bans::active(), function ($b) { return strpos((string)($b['source'] ?? ''), 'hive:') === 0; });
        
        ?>

        <div class="teg-wrap">
            <div class="teg-header">
                <div class="teg-title"><span class="dashicons dashicons-networking" style="font-size:32px;"></span> Tegatai Hive</div>
                <div class="teg-badge">v3</div>
            </div>
            
            <div class="teg-inner-nav">
                <a href="admin.php?page=tegatai-Secure&tab=dashboard" class="teg-back-btn">
                    <span class="dashicons dashicons-arrow-left-alt" style="margin-top:2px;"></span> <?php echo esc_html__('Dashboard', 'tegatai-secure'); ?>
                </a>
                <div class="teg-horizontal-tabs">
                    <span class="teg-h-tab active"><?php echo esc_html__('Network Setup', 'tegatai-secure'); ?></span>
                </div>
            </div>

            <form method="post" action="">
                <?php wp_nonce_field('save_hive_settings', 'tegatai_hive_nonce'); ?>
                <div id="sudo_nonce_container"><?php wp_nonce_field('tegatai_hive_sudo_nonce', 'tegatai_hive_sudo_nonce'); ?></div>
                
                <div class="teg-grid teg-hive-grid">
                    <div class="teg-card teg-hive-status">
                        <h3><span class="dashicons dashicons-info"></span> <?php esc_html_e('Hive Network Status', 'tegatai-secure'); ?></h3>
                        <p class="teg-switch-desc" style="margin-bottom:15px;"><?php esc_html_e('Nodes with a post-quantum key (v3) sign every message with Ed25519 and ML-DSA-65 and encrypt it with X-Wing (X25519 + ML-KEM-768). Nodes with only an Ed25519 key (v2) sign with Ed25519 and encrypt end to end; other nodes use HMAC-SHA256. Timestamps, request IDs and the signed recipient make messages replay-resistant.', 'tegatai-secure'); ?></p>
                        
                        <div class="teg-switch-row">
                            <div><span class="teg-switch-label"><?php esc_html_e('Enable Broadcast & Receive', 'tegatai-secure'); ?></span></div>
                            <label class="switch"><input type="checkbox" name="enable_hive" value="1" <?php checked($ops['enable_hive'], 1); ?>><span class="slider"></span></label>
                        </div>
                        <div class="teg-switch-row">
                            <div>
                                <span class="teg-switch-label"><?php esc_html_e('Enforce strict SSL verification', 'tegatai-secure'); ?></span>
                                <span class="teg-switch-desc" style="margin:0;"><?php esc_html_e('Uncheck only for self-signed certs/local nodes', 'tegatai-secure'); ?></span>
                            </div>
                            <label class="switch"><input type="checkbox" name="ssl_verify" value="1" <?php checked($ops['ssl_verify'], 1); ?>><span class="slider"></span></label>
                        </div>
                    </div>

                    <div class="teg-card">
                        <h3><span class="dashicons dashicons-lock"></span> <?php esc_html_e('Node Key (Ed25519)', 'tegatai-secure'); ?></h3>
                        <?php $own_pk = self::own_public_key(); ?>
                        <?php if (!self::sodium_available()) : ?>
                            <div style="background:#fef2f2; border:1px solid #fecaca; color:#991b1b; padding:12px; border-radius:6px; font-size:12px;"><?php esc_html_e('The PHP sodium extension is missing, Ed25519 is not available on this server.', 'tegatai-secure'); ?></div>
                        <?php elseif ($own_pk !== '') : ?>
                            <div style="background:#f0fdf4; border:1px solid #bbf7d0; color:#166534; padding:12px; border-radius:6px; font-size:12px; margin-bottom:10px;">
                                <strong>🔒 <?php esc_html_e('Private key loaded from the secrets folder or wp-config.php', 'tegatai-secure'); ?></strong><br>
                                <?php esc_html_e('Add this line to the peer list of every other node:', 'tegatai-secure'); ?>
                            </div>
                            <input type="text" readonly class="teg-form-input" style="font-family:monospace; font-size:11px;" onclick="this.select();" value="<?php echo esc_attr(home_url() . ' | ' . $own_pk); ?>">
                        <?php else : ?>
                            <div style="background:#fffbeb; border:1px solid #fde68a; color:#b45309; padding:12px; border-radius:6px; font-size:12px;">
                                <strong><?php esc_html_e('No node key yet.', 'tegatai-secure'); ?></strong><br>
                                <?php esc_html_e('Create it on the server as the site\'s PHP-FPM user (not as root). Tegatai never writes key files itself; this command creates the key file in the secrets folder and does not overwrite an existing one:', 'tegatai-secure'); ?>
                                <code style="display:block; margin-top:8px; word-break:break-all;"><?php echo esc_html(self::keygen_command()); ?></code>
                            </div>
                        <?php endif; ?>
                    </div>

                    <div class="teg-card">
                        <h3><span class="dashicons dashicons-shield"></span> <?php esc_html_e('Post-Quantum Node Key (v3)', 'tegatai-secure'); ?></h3>
                        <?php $own_pq = Tegatai_PQ::available() ? self::own_pq_public_key() : ''; ?>
                        <?php if (!Tegatai_PQ::available()) : ?>
                            <div style="background:#f3f4f6; border:1px solid #e5e7eb; color:#374151; padding:12px; border-radius:6px; font-size:12px;"><?php echo esc_html__('Post-quantum keys are not available on this server:', 'tegatai-secure') . ' ' . esc_html(Tegatai_PQ::reason()); ?></div>
                        <?php elseif ($own_pq !== '') : ?>
                            <div style="background:#f0fdf4; border:1px solid #bbf7d0; color:#166534; padding:12px; border-radius:6px; font-size:12px; margin-bottom:10px;">
                                <strong>⚛️ <?php esc_html_e('Post-quantum key loaded (Ed25519 + ML-DSA-65 + X-Wing)', 'tegatai-secure'); ?></strong><br>
                                <?php esc_html_e('Use this line instead of the ed25519 line in the peer list of every other node that already runs Tegatai 2.3:', 'tegatai-secure'); ?>
                                <?php if (!Tegatai_PQ::selftest_ok()) : ?><br><strong style="color:#b91c1c;"><?php esc_html_e('The post-quantum self test failed on this server: run "wp tegatai pq-selftest" as the PHP-FPM user.', 'tegatai-secure'); ?></strong><?php endif; ?>
                            </div>
                            <textarea readonly class="teg-form-input" rows="4" style="font-family:monospace; font-size:10px; word-break:break-all;" onclick="this.select();"><?php echo esc_textarea(home_url() . ' | ' . $own_pq); ?></textarea>
                        <?php else : ?>
                            <div style="background:#eff6ff; border:1px solid #bfdbfe; color:#1e3a8a; padding:12px; border-radius:6px; font-size:12px;">
                                <strong><?php esc_html_e('Optional: no post-quantum key yet.', 'tegatai-secure'); ?></strong><br>
                                <?php esc_html_e('Separate key file; the Ed25519 key stays for peers that are not switched yet. The bundled library (paragonie/pqcrypto_compat) is pure PHP and has not been independently audited; v3 always checks Ed25519 as well. Create it as the site\'s PHP-FPM user (not as root):', 'tegatai-secure'); ?>
                                <code style="display:block; margin-top:8px; word-break:break-all;"><?php echo esc_html(self::pq_keygen_command()); ?></code>
                            </div>
                        <?php endif; ?>
                    </div>

                    <div class="teg-card">
                        <h3><span class="dashicons dashicons-admin-network"></span> <?php esc_html_e('HMAC Shared Secret', 'tegatai-secure'); ?></h3>
                        <p class="teg-switch-desc"><?php esc_html_e('Only used for peers without an Ed25519 key (nodes that are not switched yet).', 'tegatai-secure'); ?></p>
                        <?php if (defined('TEGATAI_HIVE_SECRET')) : ?>
                            <div style="background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; padding: 12px; border-radius: 6px; font-size: 12px; margin-bottom:10px;">
                                <strong>🔒 <?php esc_html_e('Secret loaded from tegatai-secrets.php or wp-config.php', 'tegatai-secure'); ?></strong><br>
                                <?php esc_html_e('The secret is active and secured. It is hidden from the UI.', 'tegatai-secure'); ?>
                            </div>
                        <?php else : ?>
                            <?php if (!empty($ops['shared_secret'])) : ?>
                                <div style="background: #fffbeb; border: 1px solid #fde68a; color: #b45309; padding: 12px; border-radius: 6px; font-size: 12px; margin-bottom:10px;">
                                    <strong>⚠️ <?php esc_html_e('Secret still in the database (older version)', 'tegatai-secure'); ?></strong><br>
                                    <?php esc_html_e('Copy it into the secrets file as TEGATAI_HIVE_SECRET (command in the Secrets tab). It is then deleted from the database automatically.', 'tegatai-secure'); ?>
                                </div>
                            <?php endif; ?>
                            <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 5px;">
                                <input type="password" id="hive_secret_key" value="" class="teg-form-input" style="margin:0;" readonly autocomplete="off" placeholder="<?php echo !empty($ops['shared_secret']) ? '••••••••••••••••••••••••••••••••' : ''; ?>">
                            </div>
                            
                            <div style="display:flex; gap:8px; margin-bottom:10px; margin-top:8px;">
                                <?php if (!empty($ops['shared_secret'])) : ?>
                                    <button type="button" class="button button-secondary" id="reveal_hive_key" style="font-size:11px; padding:2px 8px !important;"><?php esc_html_e('Reveal (Sudo)', 'tegatai-secure'); ?></button>
                                <?php endif; ?>
                                <button type="button" class="button button-secondary" id="generate_hive_key" style="font-size:11px; padding:2px 8px !important;"><?php esc_html_e('Generate New', 'tegatai-secure'); ?></button>
                                <button type="button" class="button button-secondary" id="copy_hive_key" style="display: none; font-size:11px; padding:2px 8px !important;"><?php esc_html_e('Copy', 'tegatai-secure'); ?></button>
                            </div>
                            
                            <p class="teg-switch-desc"><?php esc_html_e('Secrets are not saved in the database. "Generate New" only shows a new key: put it into the secrets file as TEGATAI_HIVE_SECRET on every Hive site.', 'tegatai-secure'); ?></p>
                        <?php endif; ?>
                    </div>

                    <div class="teg-card teg-hive-peers">
                        <h3><span class="dashicons dashicons-admin-links"></span> <?php esc_html_e('Peer Node URLs', 'tegatai-secure'); ?></h3>
                        <p class="teg-switch-desc"><?php esc_html_e('One peer per line: "URL | pq:public keys" (post-quantum, v3), "URL | ed25519:public key" (v2; only public keys are stored with both) or "URL" (shared secret from the secrets file). Older "URL | pair secret" lines still work, but the pair secret is stored in the database. Peers with a key are only accepted with their signatures, pq peers only over v3.', 'tegatai-secure'); ?></p>
                        <textarea name="node_urls" class="teg-form-input" rows="8" style="word-break:break-all;" placeholder="https://example.com | ed25519:...&#10;https://another-site.net | tg_hmac_..."><?php echo esc_textarea($ops['node_urls']); ?></textarea>
                        <?php
                        $peer_list = self::get_peers($ops);
                        if ($peer_list) {
                            $n_ed = count(array_filter($peer_list, function ($p) { return !empty($p['pubkey']) && empty($p['pq']); }));
                            $n_pq = count(array_filter($peer_list, function ($p) { return !empty($p['pq']); }));
                            echo '<p class="teg-switch-desc">' . esc_html(sprintf(/* translators: 1: peers with post-quantum keys, 2: peers with Ed25519 only, 3: all peers */ __('%1$d post-quantum (v3) and %2$d Ed25519 (v2) of %3$d peers.', 'tegatai-secure'), $n_pq, $n_ed, count($peer_list))) . '</p>';
                            // Pair secrets are part of the peer list and therefore stored in the database.
                            $n_pair = count(array_filter($peer_list, function ($p) { return empty($p['pubkey']) && !empty($p['secret']); }));
                            if ($n_pair) echo '<p class="teg-switch-desc" style="color:#b45309;">⚠️ ' . esc_html(sprintf(/* translators: %d: number of peers */ __('%d peers use a pair secret, which is stored in the database with this list. Switch them to Ed25519 keys: only public keys are stored then.', 'tegatai-secure'), $n_pair)) . '</p>';
                        }
                        ?>
                        <div class="teg-switch-row">
                            <div>
                                <span class="teg-switch-label"><?php esc_html_e('Strict peer mode', 'tegatai-secure'); ?></span>
                                <span class="teg-switch-desc" style="margin:0;"><?php esc_html_e('Only accept HMAC bans from listed peers that identify themselves. Ed25519 peers are always strict.', 'tegatai-secure'); ?></span>
                            </div>
                            <label class="switch"><input type="checkbox" name="strict_peers" value="1" <?php checked($ops['strict_peers'], 1); ?>><span class="slider"></span></label>
                        </div>
                        <div class="teg-switch-row">
                            <div>
                                <span class="teg-switch-label"><?php esc_html_e('Post-quantum only', 'tegatai-secure'); ?></span>
                                <span class="teg-switch-desc" style="margin:0;"><?php esc_html_e('Only send to and accept from peers with a pq key (v3). Ed25519 and HMAC peers are neither contacted nor accepted.', 'tegatai-secure'); ?></span>
                            </div>
                            <label class="switch"><input type="checkbox" name="pq_only" value="1" <?php checked($ops['pq_only'], 1); ?>><span class="slider"></span></label>
                        </div>
                        <div class="teg-switch-row">
                            <div>
                                <span class="teg-switch-label"><?php esc_html_e('Share status with peers', 'tegatai-secure'); ?></span>
                                <span class="teg-switch-desc" style="margin:0;"><?php esc_html_e('Hourly status report for the network overview, only to post-quantum (v3) peers.', 'tegatai-secure'); ?></span>
                            </div>
                            <label class="switch"><input type="checkbox" name="share_status" value="1" <?php checked($ops['share_status'], 1); ?>><span class="slider"></span></label>
                        </div>
                    </div>

                    <div class="teg-card teg-hive-ban">
                        <h3><span class="dashicons dashicons-clock"></span> <?php esc_html_e('Ban Policy', 'tegatai-secure'); ?></h3>
                        <label class="teg-switch-label"><?php esc_html_e('Network ban duration (hours)', 'tegatai-secure'); ?></label>
                        <input type="number" name="ban_ttl_hours" min="1" max="720" value="<?php echo esc_attr((int)$ops['ban_ttl_hours']); ?>" class="teg-form-input">
                        <label class="teg-switch-label"><?php esc_html_e('Never-ban allowlist (IP / CIDR)', 'tegatai-secure'); ?></label>
                        <textarea name="protected_ips" class="teg-form-input" placeholder="203.0.113.10&#10;66.249.64.0/19"><?php echo esc_textarea($ops['protected_ips']); ?></textarea>
                        <p class="teg-switch-desc"><?php esc_html_e('Always protected as well: firewall whitelists, private ranges, this server and IPs admins logged in from (30 days).', 'tegatai-secure'); ?></p>
                        <p class="teg-switch-desc"><?php echo esc_html(sprintf(/* translators: %d: number of active bans */ __('Active network bans: %d', 'tegatai-secure'), count($active_bans))); ?></p>
                    </div>
                </div>

                <div style="margin-top:20px; display: flex; gap: 10px; align-items: center;">
                    <button type="submit" class="button button-primary"><?php esc_html_e('Save Hive Configuration', 'tegatai-secure'); ?></button>
                    <button type="button" class="button button-secondary" id="test_hive_connections"><?php esc_html_e('Test Connections', 'tegatai-secure'); ?></button>
                    <span id="test_spinner" class="spinner" style="float: none; margin: 0;"></span>
                </div>
            </form>

            <div id="test_results" style="margin-top: 20px; display: none; padding: 16px; background: #fff; border: 1px solid var(--teg-border); border-left: 4px solid var(--teg-primary); border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.02);"></div>

            <?php if (!empty($ops['enable_hive'])) self::render_overview($ops); ?>

        </div>
        <?php
    }
}

/**
 * WP-CLI commands for the Hive node key. Run them as the site's PHP-FPM user (never as root).
 */
if (defined('WP_CLI') && WP_CLI) {
    /**
     * Creates a new Ed25519 key pair for The Hive and prints the key file to STDOUT.
     *
     * Redirect the output into the key file; Tegatai does not write it itself. The public key
     * line for the other nodes is printed to STDERR. Example (as the PHP-FPM user):
     *   (umask 077; wp tegatai hive-keygen > /path/secrets/tegatai-hive-key.php.new) && mv -n /path/secrets/tegatai-hive-key.php.new /path/secrets/tegatai-hive-key.php
     *
     * With --pq it creates the post-quantum key (Ed25519 + ML-DSA-65 + X-Wing, protocol v3) for
     * the separate file tegatai-hive-pq-key.php.
     *
     * ## OPTIONS
     *
     * [--pq]
     * : Create the post-quantum key for protocol v3.
     */
    WP_CLI::add_command('tegatai hive-keygen', function ($args, $assoc_args) {
        $r = !empty($assoc_args['pq']) ? Tegatai_Hive::new_pq_key_file_content() : Tegatai_Hive::new_key_file_content();
        if (is_wp_error($r)) WP_CLI::error($r->get_error_message());
        WP_CLI::line(rtrim($r['php'], "\n"));
        // Hint goes to STDERR, so it does not end up in the redirected key file
        WP_CLI::warning('Add this line to the peer list of every other node: ' . home_url() . ' | ' . $r['public']);
    });

    /**
     * Prints this node's public key line for the peer lists of the other nodes.
     *
     * ## OPTIONS
     *
     * [--pq]
     * : Print the post-quantum (v3) line instead of the Ed25519 line.
     */
    WP_CLI::add_command('tegatai hive-pubkey', function ($args, $assoc_args) {
        $pk = !empty($assoc_args['pq']) ? Tegatai_Hive::own_pq_public_key() : Tegatai_Hive::own_public_key();
        if ($pk === '') WP_CLI::error('No Hive key yet. Create one with the command shown in the Hive screen.');
        WP_CLI::log(home_url() . ' | ' . $pk);
    });
}
