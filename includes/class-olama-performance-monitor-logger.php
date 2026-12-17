<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Logger {
    private $classifier;
    private $settings;
    private $state;
    private $cpu_start;
    private $exam = array();
    private $sampled = false;
    private $login_metrics = array();

    public function login_metrics($metrics) {
        if (!is_array($metrics)) {
            return;
        }
        // Keep request diagnostics free of user identifiers and arbitrary context.
        $this->login_metrics = array_intersect_key($metrics, array_flip(array(
            'kind', 'request', 'exam', 'network_class', 'start_ms', 'mfa_required', 'mfa_completed', 'throttled',
            'duration', 'cpu_ms', 'queries', 'sql_ms', 'peak_bytes', 'http_count', 'stages',
        )));
    }

    public function exam_write($kind, $exam, $attempt, $result) {
        $this->exam = array(
            'exam_id' => absint($exam),
            'attempt_key' => substr(wp_hash('attempt:' . $attempt), 0, 24),
            'write_result' => substr(sanitize_key($result), 0, 50),
        );
        foreach (array('previous_save_ms', 'disconnects', 'image_errors') as $metric) {
            if (isset($_POST[$metric]) && is_numeric($_POST[$metric])) {
                $this->exam[$metric] = min(600000, absint($_POST[$metric]));
            }
        }
    }
    private $rest_owner = '';
    private $rest_action = '';

    public function __construct(Olama_Performance_Monitor_Classifier $classifier) {
        $this->classifier = $classifier;
    }

    public function init() {
        $this->settings = self::get_settings();
        $this->state    = self::get_state();

        $this->sampled = !self::state_is_active($this->state);
        if ($this->sampled && !get_option('olama_ops_record')) {
            return;
        }
        if (wp_doing_ajax() && isset($_REQUEST['action']) && 'olama_ops_live' === $_REQUEST['action']) {
            return;
        }
        if ((int) get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION) !== Olama_Performance_Monitor_Activator::SCHEMA_VERSION) {
            return;
        }

        Olama_Diagnostics::begin();
        add_action('olama_login_performance_metrics', array($this, 'login_metrics'));
        add_action('olama_exam_write_result', array($this, 'exam_write'), 10, 4);
        $this->cpu_start = $this->read_cpu_us();
        add_filter('rest_pre_serve_request', array($this, 'record_rest_handler'), PHP_INT_MAX, 3);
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
            'stopped_at' => 0,
            'capture_id' => '',
        );

        $state = get_option(OLAMA_PERF_OPTION_STATE, array());
        return wp_parse_args(is_array($state) ? $state : array(), $defaults);
    }

    public static function is_currently_enabled() {
        return self::state_is_active(self::get_state());
    }

    private static function state_is_active($state) {
        return !empty($state['enabled']) && (empty($state['expires_at']) || time() < (int) $state['expires_at']);
    }

    public static function start($minutes) {
        $minutes = absint($minutes);
        if (!in_array($minutes, array(5, 15, 30), true)) {
            $minutes = 15;
        }

        $started = time();
        update_option(
            OLAMA_PERF_OPTION_STATE,
            array(
                'enabled'    => 1,
                'started_at' => $started,
                'expires_at' => $started + ($minutes * MINUTE_IN_SECONDS),
                'stopped_at' => 0,
                'capture_id' => wp_generate_uuid4(),
            ),
            false
        );
    }

    public static function stop() {
        $state = self::get_state();
        $state['enabled'] = 0;
        if (empty($state['stopped_at'])) {
            $state['stopped_at'] = time();
        }
        update_option(OLAMA_PERF_OPTION_STATE, $state, false);
    }

    public function capture() {
        $begin = microtime(true);
        $cpu_end = $this->read_cpu_us();
        $elapsed_ms = round((microtime(true) - OLAMA_PERF_REQUEST_START) * 1000, 2);
        $state = self::get_state();
        if ($this->sampled) {
            // Keep write outcomes and errors. Randomly sample other traffic.
            $limits=Olama_Diagnostics::limits();
            $rate=$limits[get_option('olama_ops_pressure',0)>time()?'pressure':'sample'];
            $status=$this->get_http_status();
            $action=$this->get_action_name($this->detect_request_type());
            $kind=Olama_Diagnostics::category($this->safe_server_value('REQUEST_URI',1000),$action,$status);
            if (!$this->exam && $kind==='Other' && $status<500 && wp_rand(1,100)>$rate) {
                return;
            }
        } elseif (empty($state['enabled']) || $state['capture_id'] !== $this->state['capture_id']) {
            return;
        }

        $cpu_us = is_int($this->cpu_start) && is_int($cpu_end) && $cpu_end >= $this->cpu_start
            ? $cpu_end - $this->cpu_start
            : null;
        $request_type = $this->detect_request_type();
        $action_name = $this->get_action_name($request_type);
        $uri = $this->safe_server_value('REQUEST_URI', 1000);
        $referer = $this->safe_server_value('HTTP_REFERER', 1000);
        $method = $this->safe_server_value('REQUEST_METHOD', 10);
        $query_count = (int) get_num_queries();
        list($request_owner, $request_action) = $this->get_request_context($request_type, $action_name, $method, $uri);
        $metadata = $this->classifier->classify($action_name, $uri, $referer, $request_type);
        $uri = preg_split('/[?#]/', $uri, 2)[0];
        $referer = $this->sampled ? '' : preg_split('/[?#]/', $referer, 2)[0];

        global $wpdb;
        $db_ms = defined('SAVEQUERIES') && SAVEQUERIES && isset($wpdb->queries)
            ? round(array_sum(array_column($wpdb->queries, 1)) * 1000, 2) : null;
        $profile=Olama_Diagnostics::profile($db_ms===null?null:$wpdb->queries);
        if ($this->login_metrics) {
            $details = $profile ? json_decode($profile, true) : array();
            $details['login'] = $this->login_metrics;
            $profile = wp_json_encode($details);
        }
        $ip=$this->client_ip();
        $country=$this->trusted_edge()?strtoupper($this->safe_server_value('HTTP_CF_IPCOUNTRY',2)):'';
        $wpdb->insert(
            $wpdb->prefix . 'olama_performance_logs',
            array(
                'created_at'              => current_time('mysql'),
                'request_type'            => $request_type,
                'module'                  => $metadata['module'],
                'action_name'             => $action_name,
                'elapsed_ms'              => $elapsed_ms,
                'peak_mb'                 => round(memory_get_peak_usage(true) / 1048576, 2),
                'query_count'             => $query_count,
                'http_status'             => $this->get_http_status(),
                'method'                  => $method,
                'user_id'                 => !$this->sampled && get_current_user_id() ? get_current_user_id() : null,
                'masked_ip'               => $this->sampled ? null : $this->mask_ip($this->client_ip()),
                'uri'                     => $uri,
                'referer'                 => $referer,
                'user_agent'              => $this->sampled ? '' : $this->safe_server_value('HTTP_USER_AGENT', 255),
                'inferred_action_prefix'  => $metadata['inferred_action_prefix'],
                'inferred_page_slug'      => $metadata['inferred_page_slug'],
                'inferred_plugin_slug'    => $metadata['inferred_plugin_slug'],
                'suggested_module'        => $metadata['suggested_module'],
                'capture_id'              => $this->sampled ? null : ($this->state['capture_id'] ?: null),
                'php_cpu_us'              => $cpu_us,
                'request_owner'           => $request_owner,
                'request_action'          => $request_action,
                'observed_at'             => time(),
                'category' => Olama_Diagnostics::category($uri,$action_name,$this->get_http_status()),
                'country' => preg_match('/^[A-Z]{2}$/D',$country)?$country:null,
                'source_key' => $ip?substr(wp_hash('traffic:'.$ip),0,16):null,
                'profile' => $profile,
                'db_ms'                   => $db_ms,
                'logger_ms'               => (microtime(true) - $begin) * 1000,
            ) + $this->exam
        );
        if (isset($this->exam['write_result']) && $this->exam['write_result']!=='ok' && !wp_next_scheduled('olama_ops_urgent')) {
            // Let the next cron runner collect the failure after this second closes.
            wp_schedule_single_event(time()+1,'olama_ops_urgent');
        }
    }

    public function record_rest_handler($served, $response, $request) {
        if ($response instanceof WP_REST_Response) {
            $handler = $response->get_matched_handler();
            $this->rest_owner = $this->classifier->callback_owner($handler['callback'] ?? null);
            $route = $response->get_matched_route();
            if ($route) {
                $this->rest_action = mb_substr($request->get_method() . ' ' . $route, 0, 191);
            }
        }
        return $served;
    }

    private function read_cpu_us() {
        if (!function_exists('getrusage')) {
            return null;
        }
        $usage = getrusage(0);
        if (!isset($usage['ru_utime.tv_sec'], $usage['ru_utime.tv_usec'], $usage['ru_stime.tv_sec'], $usage['ru_stime.tv_usec'])) {
            return null;
        }
        return ((int) $usage['ru_utime.tv_sec'] + (int) $usage['ru_stime.tv_sec']) * 1000000
            + (int) $usage['ru_utime.tv_usec'] + (int) $usage['ru_stime.tv_usec'];
    }

    private function get_request_context($type, $ajax_action, $method, $uri) {
        if ('ajax' === $type && $ajax_action) {
            foreach (array('wp_ajax_', 'wp_ajax_nopriv_') as $prefix) {
                if (did_action($prefix . $ajax_action)) {
                    return array($this->classifier->hook_owner($prefix . $ajax_action), $ajax_action);
                }
            }
            return array('', $ajax_action);
        }

        if ('rest' === $type) {
            return array($this->rest_owner, $this->rest_action ?: 'Unmatched REST route');
        }

        if ('cron' === $type) {
            return array('', 'WP-Cron (shared)');
        }

        $page_hook = $GLOBALS['page_hook'] ?? '';
        if ('admin' === $type && $page_hook && did_action($page_hook)) {
            return array($this->classifier->hook_owner($page_hook), substr($page_hook, 0, 191));
        }

        $path = (string) wp_parse_url($uri, PHP_URL_PATH);
        return array('', mb_substr(trim($method . ' ' . $path), 0, 191));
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

        if (isset($_REQUEST['action']) && is_string($_REQUEST['action'])) {
            return substr(sanitize_key(wp_unslash($_REQUEST['action'])), 0, 150);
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

    private function trusted_edge() {
        return (bool)apply_filters('olama_trusted_edge',false,$_SERVER['REMOTE_ADDR'] ?? '');
    }

    private function client_ip() {
        $ip=$_SERVER['REMOTE_ADDR'] ?? '';
        if ($this->trusted_edge()) $ip=$_SERVER['HTTP_CF_CONNECTING_IP'] ?? $ip;
        return filter_var($ip,FILTER_VALIDATE_IP)?$ip:'';
    }

    private function mask_ip($ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts    = explode('.', $ip);
            $parts[3] = '0';
            return implode('.', $parts);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return inet_ntop(substr(inet_pton($ip),0,8).str_repeat(chr(0),8));
        }

        return '';
    }

    public static function enforce_retention() {
        global $wpdb;

        $limit = max(100, absint(self::get_settings()['retention_limit']));
        $table = $wpdb->prefix . 'olama_performance_logs';
        $cutoff_id = $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", $limit - 1));

        if ($cutoff_id) {
            $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE id < %d ORDER BY id LIMIT 5000", $cutoff_id));
        }
    }
}
