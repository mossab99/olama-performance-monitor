<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Security_Installer {
    const MIGRATION_LOCK = 'olama_security_migration_lock';

    public static function maybe_migrate() {
        if (version_compare((string) get_option(OLAMA_SECURITY_OPTION_DB_VERSION, '0'), OLAMA_SECURITY_DB_VERSION, '>=')) {
            return self::schema_exists();
        }

        if (!self::acquire_migration_lock()) {
            return self::schema_exists();
        }

        self::create_schema();
        $valid = self::schema_exists();
        if ($valid) {
            add_option(OLAMA_SECURITY_OPTION_SETTINGS, self::default_settings(), '', false);
            update_option(OLAMA_SECURITY_OPTION_DB_VERSION, OLAMA_SECURITY_DB_VERSION, false);
        }
        delete_option(self::MIGRATION_LOCK);
        return $valid;
    }

    public static function default_settings() {
        return array(
            'scans_paused' => 0, 'paused_by' => 0, 'paused_at' => 0, 'pause_reason' => '',
            'quick_interval' => 300, 'heartbeat_stale' => 900,
            'email_recipients' => sanitize_email((string) get_option('admin_email')),
            'alert_cooldown' => 21600, 'reg_10_warning' => 5, 'reg_10_critical' => 20,
            'reg_60_warning' => 50, 'reg_60_critical' => 100,
            'custom_iocs' => '', 'store_full_ip' => 0, 'retention_days' => 90,
            'public_registration_approved' => 0, 'batch_entries' => 250,
            'runtime_seconds' => 8, 'max_read_bytes' => 8388608,
        );
    }

    public static function settings() {
        return wp_parse_args((array) get_option(OLAMA_SECURITY_OPTION_SETTINGS, array()), self::default_settings());
    }

    public static function ensure_initial_reference() {
        if (get_option(OLAMA_SECURITY_OPTION_INITIAL_REFERENCE, false)) {
            return;
        }
        $reference = array(
            'captured_at' => time(),
            'privileged_users' => Olama_Security_User_Monitor::privileged_user_ids(),
            'plugins' => Olama_Security_Plugin_Monitor::inventory(),
            'files' => Olama_Security_File_Monitor::critical_inventory(false),
        );
        add_option(OLAMA_SECURITY_OPTION_INITIAL_REFERENCE, $reference, '', false);
    }

    public static function uninstall() {
        if (!defined('OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL') || !OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL) {
            return;
        }
        global $wpdb;
        foreach (array('events', 'baselines', 'baseline_items', 'scans') as $suffix) {
            $wpdb->query("DROP TABLE IF EXISTS `{$wpdb->prefix}olama_security_{$suffix}`");
        }
        foreach (array(OLAMA_SECURITY_OPTION_SETTINGS, OLAMA_SECURITY_OPTION_DB_VERSION, OLAMA_SECURITY_OPTION_INITIAL_REFERENCE, OLAMA_SECURITY_OPTION_HEARTBEAT, self::MIGRATION_LOCK, 'olama_security_scan_lock_foundation', 'olama_security_upload_cursor', 'olama_security_initial_upload_reference', 'olama_security_initial_upload_reference_complete', 'olama_security_registration_times', 'olama_security_last_foundation_snapshot', 'olama_security_repair_ioc_catalog_self_scan', 'olama_security_repair_111_expected_update', 'olama_security_repair_112_expected_hashes', 'olama_security_expected_self_hashes', 'olama_security_code_version', 'olama_security_recovery', 'olama_security_pending_notifications') as $option) {
            delete_option($option);
        }
        foreach (array('olama_security_quick_scan', 'olama_security_heartbeat', 'olama_security_notify', 'olama_security_continue_scan') as $hook) {
            wp_clear_scheduled_hook($hook);
        }
        delete_transient('olama_security_expected_self_update');
    }

    public static function repair_110_false_positive() {
        if (get_option('olama_security_repair_ioc_catalog_self_scan', false)) {
            return;
        }
        global $wpdb;
        $table = $wpdb->prefix . 'olama_security_events';
        $object_key = 'plugins/' . basename(OLAMA_PERF_DIR) . '/includes/security/class-olama-security-ioc.php';
        $wpdb->query(
            $wpdb->prepare(
                "UPDATE {$table} SET status='RESOLVED', resolved_at=%s, updated_at=%s, title=%s, description=%s WHERE event_type='critical_file_integrity' AND object_key=%s AND title='Known IOC detected in monitored file' AND status IN ('OPEN','ACKNOWLEDGED')",
                current_time('mysql'),
                current_time('mysql'),
                'Resolved false positive: built-in IOC catalog',
                'Resolved automatically: the built-in IOC catalog contains incident indicators by design and remains protected by SHA256 self-integrity monitoring.',
                $object_key
            )
        );
        add_option('olama_security_repair_ioc_catalog_self_scan', time(), '', false);
    }

    public static function repair_111_expected_update() {
        if (get_option('olama_security_repair_111_expected_update', false)) { return; }
        global $wpdb;
        $base = 'plugins/' . basename(OLAMA_PERF_DIR) . '/includes/security/';
        $keys = array($base.'class-olama-security-admin.php',$base.'class-olama-security-bootstrap.php',$base.'class-olama-security-file-monitor.php',$base.'class-olama-security-installer.php');
        $placeholders = implode(',', array_fill(0, count($keys), '%s'));
        $args = array_merge(array('Expected security monitor update — review required','Files changed by the reviewed 1.1.1 corrective deployment; hashes still require baseline review.'),$keys);
        $wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}olama_security_events SET severity='WARNING',title=%s,description=%s,updated_at=NOW() WHERE event_type='critical_file_integrity' AND status IN ('OPEN','ACKNOWLEDGED') AND object_key IN ({$placeholders})",$args));
        add_option('olama_security_repair_111_expected_update', time(), '', false);
    }

    public static function track_code_version() {
        $previous = (string) get_option('olama_security_code_version', '');
        if ($previous && version_compare($previous, OLAMA_PERF_VERSION, '<')) { set_transient('olama_security_expected_self_update', time(), 15 * MINUTE_IN_SECONDS); }
        update_option('olama_security_code_version', OLAMA_PERF_VERSION, false);
    }

    public static function repair_112_expected_hashes() {
        if (get_option('olama_security_repair_112_expected_hashes', false)) { return; }
        global $wpdb;
        $names=array('class-olama-security-admin.php','class-olama-security-bootstrap.php','class-olama-security-file-monitor.php','class-olama-security-installer.php');$base='plugins/'.basename(OLAMA_PERF_DIR).'/includes/security/';$hashes=array();
        foreach($names as $name){$path=OLAMA_PERF_DIR.'includes/security/'.$name;if(is_file($path)&&!is_link($path)){$hashes[$base.$name]=hash_file('sha256',$path);}}
        update_option('olama_security_expected_self_hashes',$hashes,false);
        if($hashes){$keys=array_keys($hashes);$marks=implode(',',array_fill(0,count($keys),'%s'));$args=array_merge(array('Expected security monitor update — review required'),$keys);$wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}olama_security_events SET severity='WARNING',title=%s,updated_at=NOW() WHERE event_type='critical_file_integrity' AND status IN ('OPEN','ACKNOWLEDGED') AND object_key IN ({$marks})",$args));}
        add_option('olama_security_repair_112_expected_hashes',time(),'',false);
    }

    private static function acquire_migration_lock() {
        $now = time();
        $lock = get_option(self::MIGRATION_LOCK, array());
        if (is_array($lock) && !empty($lock['started_at']) && ($now - (int) $lock['started_at']) > 300) {
            delete_option(self::MIGRATION_LOCK);
        }
        return add_option(self::MIGRATION_LOCK, array('started_at' => $now, 'request_id' => wp_generate_uuid4()), '', false);
    }

    private static function create_schema() {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $collate = $wpdb->get_charset_collate();

        dbDelta("CREATE TABLE {$wpdb->prefix}olama_security_events (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT, created_at datetime NOT NULL, updated_at datetime NOT NULL,
            severity varchar(20) NOT NULL, category varchar(50) NOT NULL, event_type varchar(100) NOT NULL,
            object_type varchar(50) NOT NULL, object_key text NULL, title varchar(255) NOT NULL, description text NULL,
            fingerprint varchar(64) NOT NULL, old_hash varchar(64) NULL, new_hash varchar(64) NULL,
            status varchar(20) NOT NULL DEFAULT 'OPEN', first_seen datetime NOT NULL, last_seen datetime NOT NULL,
            occurrence_count bigint(20) unsigned NOT NULL DEFAULT 1, actor_user_id bigint(20) unsigned NULL,
            masked_ip varchar(64) NULL, evidence longtext NULL, acknowledged_by bigint(20) unsigned NULL,
            acknowledged_at datetime NULL, resolved_at datetime NULL,
            PRIMARY KEY (id), UNIQUE KEY fingerprint (fingerprint), KEY created_at (created_at), KEY severity (severity),
            KEY category (category), KEY event_type (event_type), KEY status (status)
        ) {$collate};");

        dbDelta("CREATE TABLE {$wpdb->prefix}olama_security_baselines (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT, name varchar(255) NOT NULL, baseline_type varchar(30) NOT NULL DEFAULT 'TRUSTED',
            created_at datetime NOT NULL, created_by bigint(20) unsigned NOT NULL DEFAULT 0, is_active tinyint(1) NOT NULL DEFAULT 0,
            baseline_version varchar(20) NOT NULL, summary longtext NULL,
            PRIMARY KEY (id), KEY is_active (is_active), KEY baseline_type (baseline_type), KEY created_at (created_at)
        ) {$collate};");

        dbDelta("CREATE TABLE {$wpdb->prefix}olama_security_baseline_items (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT, baseline_id bigint(20) unsigned NOT NULL,
            item_type varchar(50) NOT NULL, item_key varchar(500) NOT NULL, hash_value varchar(64) NULL,
            size_bytes bigint(20) unsigned NULL, modified_at datetime NULL, metadata longtext NULL,
            review_status varchar(30) NOT NULL DEFAULT 'APPROVED', approved_by bigint(20) unsigned NULL, approved_at datetime NULL,
            PRIMARY KEY (id), KEY baseline_id (baseline_id), KEY item_type (item_type), KEY item_key (item_key(191))
        ) {$collate};");

        dbDelta("CREATE TABLE {$wpdb->prefix}olama_security_scans (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT, started_at datetime NOT NULL, finished_at datetime NULL,
            scan_type varchar(50) NOT NULL, status varchar(20) NOT NULL, phase varchar(100) NULL, cursor_state longtext NULL,
            items_checked bigint(20) unsigned NOT NULL DEFAULT 0, critical_count int(11) NOT NULL DEFAULT 0,
            high_count int(11) NOT NULL DEFAULT 0, warning_count int(11) NOT NULL DEFAULT 0, info_count int(11) NOT NULL DEFAULT 0,
            summary longtext NULL, error_message text NULL, request_id varchar(64) NOT NULL,
            PRIMARY KEY (id), KEY started_at (started_at), KEY scan_type (scan_type), KEY status (status), KEY request_id (request_id)
        ) {$collate};");
    }

    private static function schema_exists() {
        global $wpdb;
        foreach (array('events', 'baselines', 'baseline_items', 'scans') as $suffix) {
            $table = $wpdb->prefix . 'olama_security_' . $suffix;
            if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) !== $table) {
                return false;
            }
        }
        $events = $wpdb->prefix . 'olama_security_events';
        $items  = $wpdb->prefix . 'olama_security_baseline_items';
        $scans  = $wpdb->prefix . 'olama_security_scans';
        $fingerprint = $wpdb->get_row("SHOW COLUMNS FROM `{$events}` LIKE 'fingerprint'", ARRAY_A);
        $unique = $wpdb->get_row("SHOW INDEX FROM `{$events}` WHERE Key_name = 'fingerprint' AND Non_unique = 0", ARRAY_A);
        $review = $wpdb->get_row("SHOW COLUMNS FROM `{$items}` LIKE 'review_status'", ARRAY_A);
        $cursor = $wpdb->get_row("SHOW COLUMNS FROM `{$scans}` LIKE 'cursor_state'", ARRAY_A);
        return !empty($fingerprint) && !empty($unique) && !empty($review) && !empty($cursor);
    }
}
