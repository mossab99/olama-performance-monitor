<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Logger {
    private $classifier;
    private $settings;
    private $state;

    public function __construct(Olama_Performance_Monitor_Classifier $classifier) {
        $this->classifier = $classifier;
    }

    public function init() {
        $this->settings = self::get_settings();
        $this->state    = self::get_state();

        if (!$this->is_enabled()) {
            return;
        }

        register_shutdown_function(array($this, 'capture'));
    }

    public static function get_settings() {
        $defaults = array(
            'slow_threshold_ms'    => 1000,
            'memory_warning_mb'    => 128,
            'critical_duration_ms' => 10000,
            'retention_limit'      => 5000,
        );

        $settings = get_option(OLAMA_PERF_OPTION_SETTINGS, array());
        return wp_parse_args(is_array($settings) ? $settings : array(), $defaults);
    }

    public static function get_state() {
        $defaults = array(
            'enabled'    => 0,
            'started_at' => 0,
            'expires_at' => 0,
        );

        $state = get_option(OLAMA_PERF_OPTION_STATE, array());
        return wp_parse_args(is_array($state) ? $state : array(), $defaults);
    }

    public static function is_currently_enabled() {
        $state = self::get_state();
        if (empty($state['enabled'])) {
            return false;
        }

        if (!empty($state['expires_at']) && time() >= (int) $state['expires_at']) {
            update_option(
                OLAMA_PERF_OPTION_STATE,
                array(
                    'enabled'    => 0,
                    'started_at' => (int) $state['started_at'],
                    'expires_at' => (int) $state['expires_at'],
                ),
                false
            );
            return false;
        }

        return true;
    }

    private function is_enabled() {
        return self::is_currently_enabled();
    }

    public static function start($minutes) {
        $minutes = absint($minutes);
        if (!in_array($minutes, array(5, 15, 30), true)) {
            $minutes = 15;
        }

        update_option(
            OLAMA_PERF_OPTION_STATE,
            array(
                'enabled'    => 1,
                'started_at' => time(),
                'expires_at' => time() + ($minutes * MINUTE_IN_SECONDS),
            ),
            false
        );
    }

    public static function stop() {
        $state = self::get_state();
        update_option(
            OLAMA_PERF_OPTION_STATE,
            array(
                'enabled'    => 0,
                'started_at' => (int) $state['started_at'],
                'expires_at' => (int) $state['expires_at'],
            ),
            false
        );
    }

    public function capture() {
        if (!$this->is_enabled()) {
            return;
        }

        $elapsed_ms   = round((microtime(true) - OLAMA_PERF_REQUEST_START) * 1000, 2);
        $request_type = $this->detect_request_type();

        if ('ajax' !== $request_type && $elapsed_ms < (float) $this->settings['slow_threshold_ms']) {
            return;
        }

        $action_name = $this->get_action_name($request_type);
        $uri         = $this->safe_server_value('REQUEST_URI', 1000);
        $referer     = $this->safe_server_value('HTTP_REFERER', 1000);
        $metadata    = $this->classifier->classify($action_name, $uri, $referer, $request_type);

        global $wpdb;
        $wpdb->insert(
            $wpdb->prefix . 'olama_performance_logs',
            array(
                'created_at'              => current_time('mysql'),
                'request_type'            => $request_type,
                'module'                  => $metadata['module'],
                'action_name'             => $action_name,
                'elapsed_ms'              => $elapsed_ms,
                'peak_mb'                 => round(memory_get_peak_usage(true) / 1048576, 2),
                'query_count'             => (int) get_num_queries(),
                'http_status'             => $this->get_http_status(),
                'method'                  => $this->safe_server_value('REQUEST_METHOD', 10),
                'user_id'                 => get_current_user_id() ? get_current_user_id() : null,
                'masked_ip'               => $this->mask_ip($this->client_ip()),
                'uri'                     => $uri,
                'referer'                 => $referer,
                'user_agent'              => $this->safe_server_value('HTTP_USER_AGENT', 255),
                'inferred_action_prefix'  => $metadata['inferred_action_prefix'],
                'inferred_page_slug'      => $metadata['inferred_page_slug'],
                'inferred_plugin_slug'    => $metadata['inferred_plugin_slug'],
                'suggested_module'        => $metadata['suggested_module'],
            ),
            array('%s', '%s', '%s', '%s', '%f', '%f', '%d', '%d', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s')
        );

        $this->enforce_retention();
    }

    private function detect_request_type() {
        if (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
            return 'ajax';
        }

        if (defined('REST_REQUEST') && REST_REQUEST) {
            return 'rest';
        }

        if (defined('DOING_CRON') && DOING_CRON) {
            return 'cron';
        }

        if (is_admin()) {
            return 'admin';
        }

        if (defined('ABSPATH')) {
            return 'frontend';
        }

        return 'unknown';
    }

    private function get_action_name($request_type) {
        if ('ajax' !== $request_type) {
            return '';
        }

        if (isset($_REQUEST['action'])) {
            return sanitize_key(wp_unslash($_REQUEST['action']));
        }

        return '';
    }

    private function get_http_status() {
        if (function_exists('http_response_code')) {
            $status = http_response_code();
            return $status ? (int) $status : null;
        }

        return null;
    }

    private function safe_server_value($key, $max_length) {
        if (empty($_SERVER[$key])) {
            return '';
        }

        $value = sanitize_text_field(wp_unslash($_SERVER[$key]));
        return mb_substr($value, 0, $max_length);
    }

    private function client_ip() {
        foreach (array('HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR') as $key) {
            if (!empty($_SERVER[$key])) {
                $value = sanitize_text_field(wp_unslash($_SERVER[$key]));
                $parts = explode(',', $value);
                return trim($parts[0]);
            }
        }

        return '';
    }

    private function mask_ip($ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts    = explode('.', $ip);
            $parts[3] = '0';
            return implode('.', $parts);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $parts = explode(':', $ip);
            return implode(':', array_slice($parts, 0, 4)) . '::';
        }

        return '';
    }

    private function enforce_retention() {
        global $wpdb;

        $limit = max(100, absint($this->settings['retention_limit']));
        $table = $wpdb->prefix . 'olama_performance_logs';
        $cutoff_id = $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", $limit));

        if ($cutoff_id) {
            $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE id < %d", $cutoff_id));
        }
    }
}
