<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Exporter {
    public function init() {
        add_action('admin_post_olama_perf_export', array($this, 'handle_export'));
    }

    public function handle_export() {
        if (!current_user_can('olama_access_tools')) {
            wp_die(esc_html__('You do not have permission to export performance logs.', 'olama-performance-monitor'));
        }

        check_admin_referer('olama_perf_export');
        $format = isset($_GET['format']) ? sanitize_key(wp_unslash($_GET['format'])) : 'csv';
        $rows   = $this->rows();

        if ('json' === $format) {
            nocache_headers();
            header('Content-Type: application/json; charset=utf-8');
            header('Content-Disposition: attachment; filename=olama-performance-logs.json');
            echo wp_json_encode($rows, JSON_PRETTY_PRINT);
            exit;
        }

        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename=olama-performance-logs.csv');
        $out = fopen('php://output', 'w');
        if (!empty($rows)) {
            fputcsv($out, array_keys($rows[0]));
        }
        foreach ($rows as $row) {
            fputcsv($out, $row);
        }
        fclose($out);
        exit;
    }

    private function rows() {
        global $wpdb;
        return $wpdb->get_results("SELECT * FROM {$wpdb->prefix}olama_performance_logs ORDER BY created_at DESC, id DESC LIMIT 5000", ARRAY_A);
    }
}
