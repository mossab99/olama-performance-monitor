<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Activator {
    const SCHEMA_OPTION = 'olama_perf_schema_version';
    const SCHEMA_VERSION = 4;

    public static function maybe_upgrade() {
        if ((int) get_option(self::SCHEMA_OPTION) === self::SCHEMA_VERSION) {
            return true;
        }

        self::activate();
        return (int) get_option(self::SCHEMA_OPTION) === self::SCHEMA_VERSION;
    }

    public static function activate() {
        global $wpdb;

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        $charset_collate = $wpdb->get_charset_collate();
        $logs_table      = $wpdb->prefix . 'olama_performance_logs';
        $rules_table     = $wpdb->prefix . 'olama_performance_module_rules';

        $logs_sql = "CREATE TABLE {$logs_table} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            created_at datetime NOT NULL,
            request_type varchar(30) NOT NULL,
            module varchar(100) NOT NULL,
            action_name varchar(150) DEFAULT NULL,
            elapsed_ms decimal(10,2) NOT NULL DEFAULT 0,
            peak_mb decimal(10,2) NOT NULL DEFAULT 0,
            query_count int(11) NOT NULL DEFAULT 0,
            http_status int(11) DEFAULT NULL,
            method varchar(10) NOT NULL,
            user_id bigint(20) unsigned DEFAULT NULL,
            masked_ip varchar(64) DEFAULT NULL,
            uri text,
            referer text,
            user_agent text,
            inferred_action_prefix varchar(150) DEFAULT NULL,
            inferred_page_slug varchar(150) DEFAULT NULL,
            inferred_plugin_slug varchar(150) DEFAULT NULL,
            suggested_module varchar(150) DEFAULT NULL,
            capture_id char(36) DEFAULT NULL,
            php_cpu_us bigint(20) unsigned DEFAULT NULL,
            request_owner varchar(191) DEFAULT NULL,
            request_action varchar(191) DEFAULT NULL,
            exam_id bigint(20) unsigned DEFAULT NULL,
            attempt_key char(24) DEFAULT NULL,
            write_result varchar(50) DEFAULT NULL,
            previous_save_ms int(11) DEFAULT NULL,
            disconnects int(11) DEFAULT NULL,
            image_errors int(11) DEFAULT NULL,
            db_ms decimal(12,2) DEFAULT NULL,
            category varchar(24) DEFAULT NULL,
            country char(2) DEFAULT NULL,
            source_key char(16) DEFAULT NULL,
            profile text,
            logger_ms decimal(12,2) DEFAULT NULL,
            observed_at bigint(20) unsigned DEFAULT NULL,
            PRIMARY KEY  (id),
            KEY observed_at (observed_at),
            KEY capture_id (capture_id),
            KEY created_at (created_at),
            KEY request_type (request_type),
            KEY module (module),
            KEY action_name (action_name),
            KEY elapsed_ms (elapsed_ms),
            KEY peak_mb (peak_mb)
        ) {$charset_collate};";

        $rules_sql = "CREATE TABLE {$rules_table} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            module_name varchar(150) NOT NULL,
            match_type varchar(50) NOT NULL,
            match_value varchar(255) NOT NULL,
            priority int(11) NOT NULL DEFAULT 10,
            is_enabled tinyint(1) NOT NULL DEFAULT 1,
            created_at datetime NOT NULL,
            updated_at datetime DEFAULT NULL,
            PRIMARY KEY  (id),
            KEY match_type (match_type),
            KEY is_enabled (is_enabled),
            KEY priority (priority)
        ) {$charset_collate};";

        dbDelta($logs_sql);
        dbDelta($rules_sql);

        $columns = (array) $wpdb->get_col("SHOW COLUMNS FROM {$logs_table}");
        if (!array_diff(array('capture_id', 'php_cpu_us', 'request_owner', 'request_action', 'exam_id', 'attempt_key', 'write_result', 'previous_save_ms', 'disconnects', 'image_errors', 'db_ms', 'logger_ms', 'observed_at','profile','country','source_key','category'), $columns)) {
            update_option(self::SCHEMA_OPTION, self::SCHEMA_VERSION, true);
        }

        add_option(
            OLAMA_PERF_OPTION_SETTINGS,
            array(
                'slow_threshold_ms'       => 1000,
                'memory_warning_mb'       => 128,
                'critical_duration_ms'    => 10000,
                'retention_limit'         => 5000,
            )
        );

        add_option(
            OLAMA_PERF_OPTION_STATE,
            array(
                'enabled'    => 0,
                'started_at' => 0,
                'expires_at' => 0,
            )
        );
    }
}
