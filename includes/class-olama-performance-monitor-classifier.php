<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Classifier {
    const CACHE_GROUP_KEY = 'olama_perf_detection_cache_keys';

    public function classify($action_name, $uri, $referer, $request_type = '', $inferred_page_slug = '', $inferred_plugin_slug = '') {
        $context = array(
            'action_name' => (string) $action_name,
            'uri'         => (string) $uri,
            'referer'     => (string) $referer,
            'request_type' => (string) $request_type,
            'page_slug'   => $this->extract_page_slug($uri),
            'plugin_slug' => sanitize_key((string) $inferred_plugin_slug),
        );
        if (!$context['page_slug']) {
            $context['page_slug'] = $this->extract_page_slug($referer);
        }
        if (!$context['page_slug'] && $inferred_page_slug) {
            $context['page_slug'] = sanitize_key($inferred_page_slug);
        }

        $base = array(
            'module'                 => 'Unknown',
            'inferred_action_prefix' => $this->infer_action_prefix($context['action_name']),
            'inferred_page_slug'     => $context['page_slug'],
            'inferred_plugin_slug'   => $context['plugin_slug'],
            'suggested_module'       => '',
        );

        $admin_rule = $this->match_admin_rule($context);
        if ($admin_rule) {
            $base['module'] = $admin_rule;
            return $base;
        }

        $built_in = $this->match_built_in($context);
        if ($built_in) {
            $base['module'] = $built_in;
            return $base;
        }

        if ($context['action_name']) {
            $owner = $this->detect_ajax_owner($context['action_name']);
            if (!empty($owner['module'])) {
                $base['module'] = $owner['module'];
            }
            if (!empty($owner['plugin_slug'])) {
                $base['inferred_plugin_slug'] = $owner['plugin_slug'];
                $base['suggested_module']     = $owner['plugin_slug'];
            }
            if ('Unknown' !== $base['module']) {
                return $base;
            }
        }

        $parent_module = $this->parent_module_for_page_slug($base['inferred_page_slug']);
        if ($parent_module) {
            $base['suggested_module'] = $parent_module;
        } elseif (!empty($base['inferred_page_slug'])) {
            $base['suggested_module'] = $base['inferred_page_slug'];
        } elseif (!empty($base['inferred_action_prefix'])) {
            $base['suggested_module'] = $base['inferred_action_prefix'];
        }

        return $base;
    }

    public function clear_cache() {
        $keys = get_option(self::CACHE_GROUP_KEY, array());
        if (is_array($keys)) {
            foreach ($keys as $key) {
                delete_transient($key);
            }
        }
        delete_option(self::CACHE_GROUP_KEY);
    }

    public function valid_match_types() {
        return array('action_prefix', 'action_contains', 'page_slug', 'uri_contains', 'referer_contains', 'plugin_slug');
    }

    public function test_rule_against_log($rule, $log) {
        $context = array(
            'action_name' => isset($log['action_name']) ? $log['action_name'] : '',
            'uri'         => isset($log['uri']) ? $log['uri'] : '',
            'referer'     => isset($log['referer']) ? $log['referer'] : '',
            'page_slug'   => isset($log['inferred_page_slug']) ? $log['inferred_page_slug'] : '',
            'plugin_slug' => isset($log['inferred_plugin_slug']) ? $log['inferred_plugin_slug'] : '',
        );

        return $this->context_matches($context, $rule['match_type'], $rule['match_value']);
    }

    private function match_admin_rule($context) {
        global $wpdb;

        $rules = $wpdb->get_results(
            "SELECT * FROM {$wpdb->prefix}olama_performance_module_rules WHERE is_enabled = 1 ORDER BY priority ASC, id ASC",
            ARRAY_A
        );

        foreach ($rules as $rule) {
            if ($this->context_matches($context, $rule['match_type'], $rule['match_value'])) {
                return $rule['module_name'];
            }
        }

        return '';
    }

    private function context_matches($context, $match_type, $match_value) {
        $match_value = strtolower((string) $match_value);
        if ('' === $match_value) {
            return false;
        }

        $action = strtolower(isset($context['action_name']) ? $context['action_name'] : '');
        $uri    = strtolower(isset($context['uri']) ? $context['uri'] : '');
        $ref    = strtolower(isset($context['referer']) ? $context['referer'] : '');
        $page   = strtolower(isset($context['page_slug']) ? $context['page_slug'] : '');
        $plugin = strtolower(isset($context['plugin_slug']) ? $context['plugin_slug'] : '');

        if ('action_prefix' === $match_type) {
            return 0 === strpos($action, $match_value);
        }
        if ('action_contains' === $match_type) {
            return false !== strpos($action, $match_value);
        }
        if ('page_slug' === $match_type) {
            return $page === $match_value;
        }
        if ('uri_contains' === $match_type) {
            return false !== strpos($uri, $match_value);
        }
        if ('referer_contains' === $match_type) {
            return false !== strpos($ref, $match_value);
        }
        if ('plugin_slug' === $match_type) {
            return $plugin === $match_value;
        }

        return false;
    }

    private function match_built_in($context) {
        $haystack = strtolower($context['action_name'] . ' ' . $context['uri'] . ' ' . $context['referer']);
        $page_slug = strtolower(isset($context['page_slug']) ? $context['page_slug'] : '');
        $uri_path = strtolower((string) wp_parse_url($context['uri'], PHP_URL_PATH));

        if ('cron' === $context['request_type'] || '/wp-cron.php' === $uri_path || false !== strpos($haystack, 'wp-cron.php')) {
            return 'WordPress Cron';
        }

        if ('heartbeat' === $context['action_name']) {
            return 'WordPress Heartbeat';
        }

        $page_module = $this->parent_module_for_page_slug($page_slug);
        if ($page_module) {
            return $page_module;
        }

        $rules = array(
            'Olama Oracle Sync'     => array('olama_oracle_'),
            'Olama Core'            => array('olama_core_', 'olama-core'),
            'Olama Exam'            => array('olama_exam_', 'olama-exam'),
            'Academy Media Library' => array('academy_', 'academy-media-library'),
            'Olama School'          => array('olama_school_', 'olama-school'),
        );

        foreach ($rules as $module => $needles) {
            foreach ($needles as $needle) {
                if (false !== strpos($haystack, $needle)) {
                    return $module;
                }
            }
        }

        return '';
    }

    private function detect_ajax_owner($action_name) {
        $cache_key = 'olama_perf_action_owner_' . md5($action_name);
        $cached    = get_transient($cache_key);
        if (is_array($cached)) {
            return $cached;
        }

        $this->remember_cache_key($cache_key);
        $owner = array(
            'module'      => 'Unknown',
            'plugin_slug' => '',
        );

        $file = $this->callback_file_for_action('wp_ajax_' . $action_name);
        if (!$file) {
            $file = $this->callback_file_for_action('wp_ajax_nopriv_' . $action_name);
        }

        if ($file) {
            $owner = $this->classify_file_owner($file);
        }

        set_transient($cache_key, $owner, DAY_IN_SECONDS);
        return $owner;
    }

    private function callback_file_for_action($hook_name) {
        global $wp_filter;

        if (empty($wp_filter[$hook_name]) || !is_a($wp_filter[$hook_name], 'WP_Hook')) {
            return '';
        }

        foreach ($wp_filter[$hook_name]->callbacks as $priority_callbacks) {
            foreach ($priority_callbacks as $callback_data) {
                $file = $this->reflection_file(isset($callback_data['function']) ? $callback_data['function'] : null);
                if ($file) {
                    return $file;
                }
            }
        }

        return '';
    }

    public function hook_owner($hook) {
        global $wp_filter;

        if (!did_action($hook) || !isset($wp_filter[$hook]) || !($wp_filter[$hook] instanceof WP_Hook)) {
            return '';
        }

        $owners = array();
        foreach ($wp_filter[$hook]->callbacks as $priority_callbacks) {
            foreach ($priority_callbacks as $callback_data) {
                $owners[] = $this->callback_owner($callback_data['function']);
            }
        }
        $owners = array_unique($owners);
        return count($owners) === 1 ? reset($owners) : '';
    }

    public function callback_owner($callback) {
        $file = $this->reflection_file($callback);
        if (!$file) {
            return '';
        }

        $owner = $this->classify_file_owner($file);
        return 'Unknown' === $owner['module'] ? '' : mb_substr($owner['module'], 0, 191);
    }

    private function reflection_file($callback) {
        try {
            if (is_string($callback) && function_exists($callback)) {
                $reflection = new ReflectionFunction($callback);
                return $reflection->getFileName();
            }

            if (is_array($callback) && isset($callback[0], $callback[1])) {
                $reflection = new ReflectionMethod($callback[0], $callback[1]);
                return $reflection->getFileName();
            }

            if ($callback instanceof Closure) {
                $reflection = new ReflectionFunction($callback);
                return $reflection->getFileName();
            }

            if (is_string($callback) && false !== strpos($callback, '::')) {
                $reflection = new ReflectionMethod($callback);
                return $reflection->getFileName();
            }

            if (is_object($callback) && is_callable($callback)) {
                $reflection = new ReflectionMethod($callback, '__invoke');
                return $reflection->getFileName();
            }
        } catch (ReflectionException $e) {
            return '';
        }

        return '';
    }

    private function classify_file_owner($file) {
        $file       = wp_normalize_path($file);
        $plugins    = wp_normalize_path(WP_PLUGIN_DIR);
        $themes     = wp_normalize_path(get_theme_root());
        $ABSPATH    = wp_normalize_path(ABSPATH);
        $plugin_uri = wp_normalize_path(WPMU_PLUGIN_DIR);

        foreach (array($plugins, $plugin_uri) as $plugin_root) {
            if (0 === strpos($file, trailingslashit($plugin_root))) {
                $relative = ltrim(substr($file, strlen(trailingslashit($plugin_root))), '/');
                $parts    = explode('/', $relative);
                $slug     = sanitize_key($parts[0]);
                return array(
                    'module'      => $slug,
                    'plugin_slug' => $slug,
                );
            }
        }

        if (0 === strpos($file, trailingslashit($themes))) {
            $theme = wp_get_theme();
            return array(
                'module'      => 'Theme: ' . $theme->get('Name'),
                'plugin_slug' => '',
            );
        }

        if (0 === strpos($file, $ABSPATH)) {
            return array(
                'module'      => 'WordPress Core',
                'plugin_slug' => '',
            );
        }

        return array(
            'module'      => 'Unknown',
            'plugin_slug' => '',
        );
    }

    private function extract_page_slug($url_or_uri) {
        if (!$url_or_uri) {
            return '';
        }

        $parts = wp_parse_url($url_or_uri);
        if (empty($parts['query'])) {
            return '';
        }

        parse_str($parts['query'], $query);
        return !empty($query['page']) ? sanitize_key($query['page']) : '';
    }

    private function parent_module_for_page_slug($page_slug) {
        $page_slug = strtolower((string) $page_slug);
        if (!$page_slug) {
            return '';
        }

        if (0 === strpos($page_slug, 'olama-oracle-sync')) {
            return 'Olama Oracle Sync';
        }
        if (0 === strpos($page_slug, 'olama-core')) {
            return 'Olama Core';
        }
        if (0 === strpos($page_slug, 'olama-exam')) {
            return 'Olama Exam';
        }
        if (0 === strpos($page_slug, 'olama-school')) {
            return 'Olama School';
        }
        if (false !== strpos($page_slug, 'academy-media-library') || 0 === strpos($page_slug, 'academy-')) {
            return 'Academy Media Library';
        }

        return '';
    }

    private function infer_action_prefix($action_name) {
        if (!$action_name || false === strpos($action_name, '_')) {
            return '';
        }

        $parts = explode('_', $action_name);
        if (count($parts) >= 2) {
            return sanitize_key($parts[0] . '_' . $parts[1]);
        }

        return sanitize_key($parts[0]);
    }

    private function remember_cache_key($cache_key) {
        $keys = get_option(self::CACHE_GROUP_KEY, array());
        if (!is_array($keys)) {
            $keys = array();
        }
        if (!in_array($cache_key, $keys, true)) {
            $keys[] = $cache_key;
            update_option(self::CACHE_GROUP_KEY, array_slice($keys, -1000), false);
        }
    }
}
