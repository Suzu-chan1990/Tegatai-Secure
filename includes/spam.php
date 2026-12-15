<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Request headers (IP, user agent, URI) are read raw for fingerprints and comparisons; output is escaped and SQL is prepared
// phpcs:disable WordPress.Security.NonceVerification -- Public forms (login, 2FA, comments, anti-spam) have no logged-in user; they are protected by signed tokens, cookies or a captcha (Turnstile / reCAPTCHA) instead of nonces

/* TEGATAI_SPAM_JS_TIMER_V1 applied */
class Tegatai_Spam {
    private $trash_domains = ['yopmail.com', 'mailinator.com', 'guerrillamail.com', 'sharklasers.com', 'trashmail.com', '10minutemail.com', 'temp-mail.org', 'throwawaymail.com'];
    
    public function __construct() {
        $ops = tegatai_get_setting('tegatai_options');
        
        if (!empty($ops['enable_honeypot'])) { 
            add_action('comment_form_default_fields', [$this, 'add_honeypot_field']); 
            add_filter('preprocess_comment', [$this, 'check_honeypot']); 
        }
        
        if (!empty($ops['enable_bot_timer'])) { 
            add_action('comment_form_default_fields', [$this, 'add_timestamp_field']);
            // Default fields are only rendered for guests; logged-in commenters need the fields too
            add_action('comment_form_logged_in_after', [$this, 'render_timestamp_field']);
            add_action('wp_enqueue_scripts', [$this, 'inject_bot_timer_js']);
            add_filter('preprocess_comment', [$this, 'check_timestamp']); 
        }
        
        if (!empty($ops['spam_max_links']) && intval($ops['spam_max_links']) > 0) {
            add_filter('preprocess_comment', [$this, 'check_link_limit']);
        }
        
        if (!empty($ops['spam_block_trashmail'])) { 
            add_filter('preprocess_comment', [$this, 'check_email_domain']); 
            add_filter('registration_errors', [$this, 'check_registration_email'], 10, 3); 
        }
        
        if (!empty($ops['spam_check_referrer'])) {
            add_filter('preprocess_comment', [$this, 'check_referrer']);
        }
        
        // CAPTCHA: Cloudflare Turnstile or Google reCAPTCHA, never both (reCAPTCHA wins, see Tegatai_Captcha)
        $captcha = class_exists('Tegatai_Captcha') ? Tegatai_Captcha::provider($ops) : (!empty($ops['enable_turnstile']) ? 'turnstile' : '');
        if ($captcha === 'turnstile') {
            // The provider script is only loaded where a comment form is actually shown, so visitors of
            // other pages never contact the captcha provider.
            add_action('comment_form_before', [$this, 'turnstile_script']);
            add_action('comment_form_after_fields', [$this, 'turnstile_field']);
            add_action('comment_form_logged_in_after', [$this, 'turnstile_field']);
        } elseif ($captcha === 'recaptcha') {
            add_action('comment_form_before', ['Tegatai_Captcha', 'recaptcha_enqueue_script']);
            add_action('comment_form_after_fields', [$this, 'recaptcha_field']);
            add_action('comment_form_logged_in_after', [$this, 'recaptcha_field']);
        }
        if ($captcha !== '') {
            add_filter('preprocess_comment', [$this, 'captcha_verify_comment']);
        }
    }

    // --- TURNSTILE LOGIC ---
    public function turnstile_script() { 
        // Cloudflare Turnstile can only be loaded from Cloudflare (no self-hosting possible)
        wp_enqueue_script('cf-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', [], null, true); // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent, WordPress.WP.EnqueuedResourceParameters.MissingVersion 
    }
    
    public function turnstile_field() { 
        $ops = tegatai_get_setting('tegatai_options'); 
        if(!empty($ops['turnstile_site_key'])) {
            echo '<div class="cf-turnstile" data-sitekey="'.esc_attr($ops['turnstile_site_key']).'" style="margin-bottom:15px;"></div>'; 
        }
    }
    
    // Pingbacks/trackbacks also pass preprocess_comment but can never carry form fields
    private function is_ping($d) {
        return in_array($d['comment_type'] ?? '', ['pingback', 'trackback'], true);
    }

    public function recaptcha_field() {
        Tegatai_Captcha::recaptcha_field('comment', 'margin-bottom:15px;');
    }

    public function captcha_verify_comment($commentdata) {
        if (current_user_can('moderate_comments') || $this->is_ping($commentdata)) return $commentdata;
        $ops = tegatai_get_setting('tegatai_options');
        $provider = Tegatai_Captcha::provider($ops);
        $secret = $provider === 'recaptcha' ? tegatai_secret('TEGATAI_RECAPTCHA_SECRET') : tegatai_secret('TEGATAI_TURNSTILE_SECRET');
        if ($provider === '' || empty($secret)) return $commentdata;

        $result = Tegatai_Captcha::check($provider, $ops, 'comment');
        if ($result['ok']) return $commentdata;

        if (class_exists('Tegatai_Logger')) {
            Tegatai_Logger::log('SPAM-BOT', Tegatai_Captcha::label($provider) . ' failed (Comment, ' . $result['reason'] . ': ' . $result['detail'] . ')');
        }
        if ($result['reason'] === 'unreachable') {
            wp_die(esc_html__('The captcha service could not be reached. Please go back and try again in a moment.', 'tegatai-secure'), 'Spam', ['response' => 503, 'back_link' => true]);
        }
        wp_die(esc_html__('Captcha verification failed. Please go back, reload the page and try again.', 'tegatai-secure'), 'Spam', ['response' => 403, 'back_link' => true]);
    }

    public function check_email_domain($d) { 
        if (current_user_can('moderate_comments')) return $d; 
        if ($this->is_trash_mail($d['comment_author_email'])) wp_die('Disposable email not allowed.', 'Spam', ['response'=>403]); 
        return $d; 
    }
    
    public function check_registration_email($e, $u, $em) { 
        if ($this->is_trash_mail($em)) $e->add('invalid_email', 'Disposable email not allowed.'); 
        return $e; 
    }
    
    private function is_trash_mail($e) { 
        $p=explode('@',strtolower(trim((string)$e)));
        return count($p)===2 && in_array($p[1], $this->trash_domains, true);
    }

    public function check_referrer($d) {
        if (current_user_can('moderate_comments') || $this->is_ping($d)) return $d;
        $r = tegatai_server('HTTP_REFERER', 2048);
        // Compare hosts exactly ("site.com.evil.tld" must not match), scheme does not matter
        $rh=strtolower((string)wp_parse_url($r, PHP_URL_HOST));
        $hh=strtolower((string)wp_parse_url(home_url(), PHP_URL_HOST));
        if($rh===''||$rh!==$hh) wp_die('Invalid Referrer.', 'Spam', ['response'=>403]);
        return $d;
    }
    
    public function add_honeypot_field($f) { 
        $f['tegatai_hp'] = '<p style="display:none;"><label>Leave empty:</label><input type="text" name="tegatai_hp_check" value="" /></p>'; 
        return $f; 
    }
    
    public function check_honeypot($d) { 
        if (current_user_can('moderate_comments')) return $d; 
        if (!empty($_POST['tegatai_hp_check'])) { 
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('SPAM', "Honeypot"); 
            wp_die('Spam detected.', 'Spam', ['response'=>403]); 
        } 
        return $d; 
    }

    // --- BOT TIMER LOGIC ---
    private function timestamp_fields_html() {
        // Both hooks can fire for the same form (e.g. block themes); render the fields only once.
        static $rendered = false;
        if ($rendered) return '';
        $rendered = true;
        $ts = time();
        $h = wp_hash($ts.'tegatai_salt');
        return '<input type="hidden" name="tegatai_ts_val" value="'.$ts.'"/>' .
               '<input type="hidden" name="tegatai_ts_hash" value="'.esc_attr($h).'"/>' .
               '<input type="hidden" name="tegatai_js_time" value="0"/>';
    }

    public function add_timestamp_field($f) {
        $f['tegatai_ts'] = $this->timestamp_fields_html();
        return $f;
    }

    public function render_timestamp_field() {
        echo wp_kses($this->timestamp_fields_html(), TEGATAI_KSES_INPUT);
    }

    // Front end script that measures the time until a form is sent (single posts and pages only).
    public function inject_bot_timer_js() {
        if (is_single() || is_page()) {
            wp_enqueue_script('tegatai-bot-timer', TEGATAI_URL . 'js/bot-timer.js', [], TEGATAI_VERSION, ['in_footer' => true, 'strategy' => 'defer']);
        }
    }

    public function check_timestamp($d) {
        if (current_user_can('moderate_comments') || $this->is_ping($d)) return $d;

        // Server-side check: signed render timestamp, cannot be faked by posting tegatai_js_time
        $ts = isset($_POST['tegatai_ts_val']) && is_string($_POST['tegatai_ts_val']) ? (int) $_POST['tegatai_ts_val'] : 0;
        $h  = isset($_POST['tegatai_ts_hash']) && is_string($_POST['tegatai_ts_hash']) ? $_POST['tegatai_ts_hash'] : '';
        if (!$ts || !hash_equals(wp_hash($ts.'tegatai_salt'), $h) || (time() - $ts) < 3) {
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('SPAM', 'Bot Timer (Missing/invalid or too fast timestamp)');
            wp_die('Spam detected. Please enable JavaScript or type slower.', 'Spam', ['response'=>403]);
        }

        $time_spent = isset($_POST['tegatai_js_time']) ? absint(wp_unslash($_POST['tegatai_js_time'])) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- comment form field
        // Falls kein JS aktiviert ist, ist der Wert 0. Wenn zu schnell getippt wird (< 3 Sekunden), blockiert.
        if ($time_spent < 3000) {
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('SPAM', 'Bot Timer (Too fast or JS disabled)');
            wp_die('Spam detected. Please enable JavaScript or type slower.', 'Spam', ['response'=>403]);
        }
        return $d;
    }

    public function check_link_limit($d) {
        if (current_user_can('moderate_comments')) return $d;
        $ops = tegatai_get_setting('tegatai_options');
        $m = intval($ops['spam_max_links'] ?? 0);
        
        if ($m > 0 && preg_match_all('/(http|https|ftp):\/\//i', $d['comment_content'], $x) > $m) {
            if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('SPAM', 'Link Limit');
            wp_die('Too many links.', 'Spam', ['response'=>403]);
        }
        return $d;
    }
}
