<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Cooperation with the Bakkuappu backup plugin (2.0.8 or newer), only through its public
 * interface Bakkuappu\Integration\Api (never its internal classes):
 *
 * - Handover: while Bakkuappu backs up reliably (key, schedule on, last job not failed, a
 *   backup younger than 8 days), Tegatai pauses its own scheduled backups. As soon as one of
 *   these conditions fails, Tegatai's schedule runs again on its own. Manual Tegatai backups,
 *   key download and recovery sheet always stay available. "Keep Tegatai backups" switches
 *   the handover off.
 * - Incident snapshots: on a security incident (file quarantined, log chain broken) Tegatai
 *   asks Bakkuappu for a database backup, at most one every 6 hours. Files are only included
 *   as an incremental backup when Bakkuappu's incremental schedule is on (a full files
 *   backup can be very large).
 * - "Back up now" from the Backup tab, and Bakkuappu's finished jobs in Tegatai's log and
 *   timeline.
 */
class Tegatai_Bakkuappu {
    const MAX_AGE        = 8 * DAY_IN_SECONDS;
    const INCIDENT_GAP   = 6 * HOUR_IN_SECONDS;
    const OPT_STATE      = 'tegatai_bakkuappu_handover';
    const OPT_INCIDENT   = 'tegatai_bakkuappu_incident_last';

    public static function init() {
        add_action('tegatai_incident', [__CLASS__, 'on_incident'], 10, 2);
        add_action('bakkuappu_job_finished', [__CLASS__, 'on_job_finished']);
        add_action('tegatai_daily_maintenance', [__CLASS__, 'sync_state']);
        add_action('admin_post_tegatai_bakkuappu_now', [__CLASS__, 'handle_backup_now']);
    }

    /** Bakkuappu with the interface (2.0.8+) is active. */
    public static function available() {
        return class_exists('Bakkuappu\\Integration\\Api') && defined('Bakkuappu\\Integration\\Api::VERSION') && \Bakkuappu\Integration\Api::VERSION >= 1;
    }

    /** Bakkuappu is active but too old for the interface. */
    public static function outdated() {
        return defined('BAKKUAPPU_VERSION') && !self::available();
    }

    public static function status() {
        if (!self::available()) return null;
        try {
            $s = \Bakkuappu\Integration\Api::status();
            return is_array($s) ? $s : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Whether Bakkuappu backs up reliably, with the reason when not.
     *
     * @return array{0:bool,1:string}
     */
    public static function reliable($s = null) {
        $s = $s ?? self::status();
        if (!$s) return [false, __('Bakkuappu 2.0.8 or newer is not active.', 'tegatai-secure')];
        if (empty($s['can_backup'])) return [false, __('Bakkuappu has no key for backups.', 'tegatai-secure')];
        if (($s['schedule'] ?? 'off') === 'off' && ($s['inc_schedule'] ?? 'off') === 'off') return [false, __('Bakkuappu has no schedule.', 'tegatai-secure')];
        if (in_array($s['job']['status'] ?? '', ['error', 'aborted'], true)) return [false, __('The last Bakkuappu job failed.', 'tegatai-secure')];
        $newest = max((int) ($s['last_db'] ?? 0), (int) ($s['last_files'] ?? 0));
        if (!$newest) return [false, __('Bakkuappu has not made a backup yet.', 'tegatai-secure')];
        if ($newest < time() - self::MAX_AGE) return [false, __('The newest Bakkuappu backup is older than 8 days.', 'tegatai-secure')];
        return [true, ''];
    }

    /** Tegatai's scheduled backups are paused right now. */
    public static function handover_active() {
        $ops = tegatai_get_setting('tegatai_options', []);
        if (!empty($ops['bakkuappu_keep_tegatai_backups'])) return false;
        return self::reliable()[0];
    }

    /** Logs a change of the handover state once (log and timeline). */
    public static function sync_state() {
        if (!self::available() && get_option(self::OPT_STATE, null) === null) return;
        $now = self::handover_active();
        $was = (bool) get_option(self::OPT_STATE, false);
        if ($now === $was) return;
        update_option(self::OPT_STATE, $now, false);
        $msg = $now
            ? 'Bakkuappu backs up reliably: scheduled Tegatai backups are paused.'
            : 'Scheduled Tegatai backups run again: ' . (!empty(tegatai_get_setting('tegatai_options', [])['bakkuappu_keep_tegatai_backups']) ? 'Keep scheduled Tegatai backups is switched on.' : self::reliable()[1]);
        if (class_exists('Tegatai_Logger')) Tegatai_Logger::log('INFO', $msg);
        if (class_exists('Tegatai_Timeline')) Tegatai_Timeline::add('backup', $msg);
    }

    /** Called by Tegatai_Backup::cron_job(): true when the scheduled Tegatai backup is skipped. */
    public static function skip_scheduled_backup() {
        self::sync_state();
        return self::handover_active();
    }

    // --- Incident snapshots ---

    public static function incident_backups_enabled() {
        $ops = tegatai_get_setting('tegatai_options', []);
        // On by default when Bakkuappu is present (the key was never saved)
        return !is_array($ops) || !array_key_exists('bakkuappu_incident_backups', $ops) || !empty($ops['bakkuappu_incident_backups']);
    }

    /**
     * @param string $kind   quarantine | log_chain
     * @param string $detail short description
     */
    public static function on_incident($kind, $detail = '') {
        if (!self::available() || !self::incident_backups_enabled()) return;
        $last = (int) get_option(self::OPT_INCIDENT, 0);
        if ($last && (time() - $last) < self::INCIDENT_GAP) return;
        $labels = ['quarantine' => 'file quarantined', 'log_chain' => 'log chain broken'];
        $reason = 'Security incident (' . ($labels[$kind] ?? sanitize_key($kind)) . ')' . ($detail !== '' ? ': ' . $detail : '');
        update_option(self::OPT_INCIDENT, time(), false);
        [$ok, $msg] = \Bakkuappu\Integration\Api::requestBackup('db', $reason, 'Tegatai Secure');
        $line = $ok ? 'Bakkuappu database snapshot requested: ' . $reason : 'Bakkuappu snapshot not started (' . $msg . '): ' . $reason;
        if (class_exists('Tegatai_Logger')) Tegatai_Logger::log($ok ? 'INFO' : 'SEC-WARN', $line);
        if (class_exists('Tegatai_Timeline')) Tegatai_Timeline::add('backup', $line);
    }

    // --- Events from Bakkuappu ---

    public static function on_job_finished($job) {
        if (!is_array($job)) return;
        $kinds = ['backup' => 'backup', 'restore' => 'restore', 'verify' => 'verification'];
        $kind = $kinds[$job['kind'] ?? ''] ?? 'job';
        $ok = ($job['status'] ?? '') === 'done';
        // Successful scheduled backups are routine: only failures, restores and requested jobs are logged
        if ($ok && $kind === 'backup' && ($job['trigger'] ?? '') === 'schedule') {
            self::sync_state();
            return;
        }
        $line = sprintf('Bakkuappu %s (%s) %s: %s', $kind, (string) ($job['detail'] ?? ''), $ok ? 'finished' : 'FAILED', substr((string) ($job['summary'] ?? ''), 0, 200));
        if (class_exists('Tegatai_Logger')) Tegatai_Logger::log($ok ? 'INFO' : 'SEC-WARN', $line);
        if (class_exists('Tegatai_Timeline') && (!$ok || $kind === 'restore')) Tegatai_Timeline::add('backup', $line);
        self::sync_state();
    }

    // --- Backup tab ---

    public static function handle_backup_now() {
        if (!current_user_can('manage_options')) wp_die('Access Denied', 403);
        check_admin_referer('tegatai_bakkuappu_now');
        $type = (isset($_POST['bkp_type']) && sanitize_key(wp_unslash($_POST['bkp_type'])) === 'incremental') ? 'incremental' : 'db';
        $msg = 'bkp_failed';
        if (self::available()) {
            [$ok, $text] = \Bakkuappu\Integration\Api::requestBackup($type, 'Started from the Backup tab', 'Tegatai Secure');
            $msg = $ok ? 'bkp_started' : 'bkp_failed';
            if (!$ok) set_transient('tegatai_bakkuappu_msg_' . get_current_user_id(), $text, 120);
        }
        wp_safe_redirect(admin_url('admin.php?page=tegatai-Secure&tab=backups&msg=' . $msg));
        exit;
    }

    /** Card at the top of the Backup tab. */
    public static function render_card($render_toggle) {
        if (self::outdated()) {
            echo '<div class="teg-grid" style="margin-bottom:16px;"><div class="teg-card" style="grid-column:1 / -1;"><h3>Bakkuappu</h3>';
            echo '<p class="teg-switch-desc" style="display:block; margin:0;">' . esc_html__('Bakkuappu is active. Update it to version 2.0.8 or newer so Tegatai can work together with it (backup handover, snapshots on incidents).', 'tegatai-secure') . '</p></div></div>';
            return;
        }
        $s = self::status();
        if (!$s) return;
        [$ok, $why] = self::reliable($s);
        $ops = tegatai_get_setting('tegatai_options', []);
        $keep = !empty($ops['bakkuappu_keep_tegatai_backups']);
        $msg = isset($_GET['msg']) ? sanitize_key(wp_unslash($_GET['msg'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only

        echo '<div class="teg-grid teg-bkp-grid" style="margin-bottom:16px;">';

        // Status
        echo '<div class="teg-card"><h3><span class="dashicons dashicons-backup" style="vertical-align:middle;"></span> Bakkuappu <code style="font-size:11px;">' . esc_html($s['version']) . '</code></h3>';
        if ($msg === 'bkp_started') {
            echo '<div class="teg-bkp-note ok">' . esc_html__('Bakkuappu backup started in the background. Its progress is in the Bakkuappu log.', 'tegatai-secure') . '</div>';
        } elseif ($msg === 'bkp_failed') {
            $text = (string) get_transient('tegatai_bakkuappu_msg_' . get_current_user_id());
            echo '<div class="teg-bkp-note bad">' . esc_html__('The Bakkuappu backup could not be started.', 'tegatai-secure') . ($text !== '' ? ' ' . esc_html($text) : '') . '</div>';
        }
        $modes = ['pq' => __('post-quantum key', 'tegatai-secure'), 'sealed' => __('public key (X25519)', 'tegatai-secure'), 'symmetric' => __('master key', 'tegatai-secure'), 'none' => __('no key', 'tegatai-secure')];
        $sched = ['off' => __('off', 'tegatai-secure'), 'daily' => __('daily', 'tegatai-secure'), 'weekly' => __('weekly', 'tegatai-secure')];
        $date = static function ($t) {
            return $t ? esc_html(wp_date('Y-m-d H:i', (int) $t)) : '–';
        };
        echo '<table class="teg-bkp-facts">';
        echo '<tr><th>' . esc_html__('Key', 'tegatai-secure') . '</th><td>' . esc_html($modes[$s['mode']] ?? $s['mode']) . '</td></tr>';
        echo '<tr><th>' . esc_html__('Schedule', 'tegatai-secure') . '</th><td>' . esc_html(($sched[$s['schedule']] ?? $s['schedule']) . ($s['schedule'] !== 'off' ? ' (' . $s['schedule_type'] . ')' : '')) . ($s['inc_schedule'] !== 'off' ? ' · ' . esc_html__('incremental daily', 'tegatai-secure') : '') . '</td></tr>';
        echo '<tr><th>' . esc_html__('Newest database backup', 'tegatai-secure') . '</th><td>' . $date($s['last_db']) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in $date
        echo '<tr><th>' . esc_html__('Newest files backup', 'tegatai-secure') . '</th><td>' . $date($s['last_files']) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in $date
        $job_states = ['done' => __('successful', 'tegatai-secure'), 'error' => __('failed', 'tegatai-secure'), 'aborted' => __('aborted', 'tegatai-secure'), 'running' => __('running', 'tegatai-secure')];
        $js = (string) ($s['job']['status'] ?? '');
        echo '<tr><th>' . esc_html__('Last job', 'tegatai-secure') . '</th><td>' . ($js !== '' ? '<span style="color:' . (in_array($js, ['error', 'aborted'], true) ? '#b91c1c' : ($js === 'running' ? '#1d4ed8' : '#15803d')) . ';">' . esc_html($job_states[$js] ?? $js) . '</span> · ' . $date($s['job']['time']) : '–') . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in $date
        echo '</table>';
        echo '<div class="teg-bkp-actions">';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="tegatai_bakkuappu_now">' . wp_kses(wp_nonce_field('tegatai_bakkuappu_now', '_wpnonce', true, false), TEGATAI_KSES_INPUT);
        echo '<input type="hidden" name="bkp_type" value="db"><input type="submit" class="button button-primary" value="' . esc_attr__('Back up database now', 'tegatai-secure') . '"' . ((!$s['can_backup'] || $s['running']) ? ' disabled' : '') . '></form>';
        echo '<a class="button button-secondary" href="' . esc_url($s['admin_url']) . '">' . esc_html__('Open Bakkuappu', 'tegatai-secure') . '</a>';
        echo '</div>';
        if ($s['running']) echo '<p class="teg-switch-desc" style="display:block; margin-top:8px;">' . esc_html__('A Bakkuappu job is running right now.', 'tegatai-secure') . '</p>';
        echo '</div>';

        // Cooperation
        echo '<div class="teg-card"><h3>' . esc_html__('Working together', 'tegatai-secure') . '</h3>';
        if ($keep) {
            echo '<div class="teg-bkp-note">' . esc_html__('Tegatai and Bakkuappu both make their scheduled backups (switched on below).', 'tegatai-secure') . '</div>';
        } elseif ($ok) {
            echo '<div class="teg-bkp-note ok">✓ ' . esc_html__('Bakkuappu backs up reliably: scheduled Tegatai backups are paused. If Bakkuappu stops backing up, Tegatai takes over again by itself.', 'tegatai-secure') . '</div>';
        } else {
            echo '<div class="teg-bkp-note warn">' . esc_html__('Scheduled Tegatai backups keep running:', 'tegatai-secure') . ' ' . esc_html($why) . '</div>';
        }
        call_user_func($render_toggle, 'bakkuappu_keep_tegatai_backups', esc_html__('Keep scheduled Tegatai backups', 'tegatai-secure'), esc_html__('Off: Tegatai pauses its scheduled backups while Bakkuappu backs up reliably. On: both plugins make their own backups.', 'tegatai-secure'));
        call_user_func($render_toggle, 'bakkuappu_incident_backups', esc_html__('Snapshot on security incidents', 'tegatai-secure'), esc_html__('When Tegatai quarantines a file or finds the log chain broken, it asks Bakkuappu for a database backup (at most one every 6 hours).', 'tegatai-secure'), self::incident_backups_enabled());
        echo '<p class="teg-switch-desc" style="display:block; margin-top:8px;">' . esc_html__('Manual Tegatai backups, the key download and the recovery sheet below always stay available. Restores are only done in Bakkuappu itself.', 'tegatai-secure') . '</p>';
        echo '</div>';

        echo '</div>';
    }
}

Tegatai_Bakkuappu::init();
