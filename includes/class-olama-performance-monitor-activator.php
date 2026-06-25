<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Activator {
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
            PRIMARY KEY  (id),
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
