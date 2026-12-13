<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Analyzer {
    private $settings;
    private $filters;

    public function __construct($filters = array()) {
        $this->settings = Olama_Performance_Monitor_Logger::get_settings();
        $this->filters  = $this->sanitize_filters($filters);
    }

    public function report() {
        $top_slowest     = $this->top_slowest();
        $top_memory      = $this->top_memory();
        $repeated_ajax   = $this->repeated_ajax();
        $slowest_modules = $this->slowest_modules();
        $unknown_modules = $this->unknown_modules();

        return array(
            'top_slowest'       => $top_slowest,
            'top_memory'        => $top_memory,
            'repeated_ajax'     => $repeated_ajax,
            'slowest_modules'   => $slowest_modules,
            'critical_events'   => $this->critical_events(),
            'recommendations'   => $this->recommendations($repeated_ajax, $unknown_modules),
            'unknown_modules'   => $unknown_modules,
            'total_logs'        => $this->total_logs(),
            'filtered_count'    => $this->filtered_count(),
            'kpis'              => $this->kpis($top_slowest, $top_memory, $repeated_ajax),
            'incident_summary'  => $this->incident_summary($top_slowest, $top_memory, $repeated_ajax, $unknown_modules),
            'type_distribution' => $this->request_type_distribution(),
            'timeline'          => $this->timeline(),
            'filters'           => $this->filters,
            'module_options'    => $this->module_options(),
            'baseline'          => $this->baseline_comparison(),
            'snapshot_summary'  => $this->snapshot_summary(),
        );
    }

    public function capture_options() {
        global $wpdb;
        return $wpdb->get_results(
            "SELECT capture_id, MIN(created_at) AS first_request
            FROM {$wpdb->prefix}olama_performance_logs
            WHERE capture_id IS NOT NULL
            GROUP BY capture_id
            ORDER BY MAX(id) DESC",
            ARRAY_A
        );
    }

    public function capture_cpu($capture_id) {
        global $wpdb;
        $table = $wpdb->prefix . 'olama_performance_logs';
        $totals = $wpdb->get_row($wpdb->prepare(
            "SELECT COUNT(*) AS requests, COUNT(php_cpu_us) AS measured, SUM(php_cpu_us) AS total_cpu_us
            FROM {$table} WHERE capture_id = %s",
            $capture_id
        ), ARRAY_A);

        $rankings = array('owners' => array(), 'actions' => array());
        if (!empty($totals['measured'])) {
            foreach (array('owners' => 'request_owner', 'actions' => 'request_owner, request_action') as $key => $columns) {
                $rankings[$key] = $wpdb->get_results($wpdb->prepare(
                    "SELECT {$columns}, COUNT(*) AS requests, SUM(php_cpu_us) AS total_cpu_us,
                        AVG(php_cpu_us) AS avg_cpu_us, SUM(query_count) AS queries
                    FROM {$table}
                    WHERE capture_id = %s AND php_cpu_us IS NOT NULL
                    GROUP BY {$columns}
                    ORDER BY total_cpu_us DESC, {$columns}
                    LIMIT 20",
                    $capture_id
                ), ARRAY_A);
            }
        }

        return array_merge($totals ?: array(), $rankings);
    }

    public function top_slowest($limit = 20) {
        global $wpdb;
        $where = $this->where_clause();
        $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}olama_performance_logs {$where['sql']} ORDER BY elapsed_ms DESC LIMIT %d", array_merge($where['values'], array($limit))), ARRAY_A);
        return $this->decorate_rows($rows);
    }

    public function top_memory($limit = 20) {
        global $wpdb;
        $where = $this->where_clause();
        $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}olama_performance_logs {$where['sql']} ORDER BY peak_mb DESC LIMIT %d", array_merge($where['values'], array($limit))), ARRAY_A);
        return $this->decorate_rows($rows);
    }

    public function repeated_ajax($limit = 20) {
        global $wpdb;
        $where = $this->where_clause(array("request_type = 'ajax'", "action_name <> ''"));
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT action_name, module, COUNT(*) AS count, AVG(elapsed_ms) AS avg_duration, MAX(elapsed_ms) AS max_duration, AVG(peak_mb) AS avg_memory, MAX(peak_mb) AS max_memory
                FROM {$wpdb->prefix}olama_performance_logs
                {$where['sql']}
                GROUP BY action_name, module
                ORDER BY count DESC, max_duration DESC
                LIMIT %d",
                array_merge($where['values'], array($limit))
            ),
            ARRAY_A
        );

        return $this->normalize_group_modules($rows, $limit);
    }

    public function slowest_modules($limit = 20) {
        global $wpdb;
        $where = $this->where_clause();
        $rows = $wpdb->get_results(
            $this->prepare_sql(
                "SELECT module, elapsed_ms
                FROM {$wpdb->prefix}olama_performance_logs
                {$where['sql']}",
                $where['values']
            ),
            ARRAY_A
        );

        $groups = array();
        foreach ($rows as $row) {
            $module = $this->parent_module_name($row['module']);
            if (!isset($groups[$module])) {
                $groups[$module] = array(
                    'module'         => $module,
                    'count'          => 0,
                    'avg_duration'   => 0,
                    'max_duration'   => 0,
                    'total_duration' => 0,
                );
            }
            $groups[$module]['count']++;
            $groups[$module]['total_duration'] += (float) $row['elapsed_ms'];
            $groups[$module]['max_duration'] = max((float) $groups[$module]['max_duration'], (float) $row['elapsed_ms']);
        }

        foreach ($groups as &$group) {
            $group['avg_duration'] = $group['count'] ? $group['total_duration'] / $group['count'] : 0;
        }
        unset($group);

        usort($groups, function ($a, $b) {
            return (float) $b['total_duration'] <=> (float) $a['total_duration'];
        });

        return array_slice($groups, 0, $limit);
    }

    public function critical_events($limit = 50) {
        global $wpdb;
        $duration = (float) $this->settings['critical_duration_ms'];
        $memory   = (float) $this->settings['memory_warning_mb'];
        $where    = $this->where_clause(array('(elapsed_ms >= %f OR peak_mb >= %f)'), array($duration, $memory));
        $events   = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT * FROM {$wpdb->prefix}olama_performance_logs {$where['sql']} ORDER BY created_at DESC LIMIT %d",
                array_merge($where['values'], array($limit))
            ),
            ARRAY_A
        );

        $repeated_where = $this->where_clause(array("request_type = 'ajax'", "action_name <> ''"));
        $repeated = $wpdb->get_results(
            $this->prepare_sql(
                "SELECT action_name, module, COUNT(*) AS repeats, MAX(elapsed_ms) AS elapsed_ms, MAX(peak_mb) AS peak_mb, MAX(created_at) AS created_at
            FROM {$wpdb->prefix}olama_performance_logs
            {$repeated_where['sql']}
            GROUP BY action_name, module
            HAVING repeats > 30
            ORDER BY repeats DESC",
                $repeated_where['values']
            ),
            ARRAY_A
        );

        return array('events' => $this->decorate_rows($events), 'repeated' => $repeated);
    }

    public function recommendations($repeated_ajax = null, $unknown_modules = null) {
        $repeated_ajax = null === $repeated_ajax ? $this->repeated_ajax(100) : $repeated_ajax;
        $unknown_modules = null === $unknown_modules ? $this->unknown_modules(20) : $unknown_modules;
        $cards = array();

        foreach ($repeated_ajax as $row) {
            $action = $row['action_name'];
            if ('academy_upload_media_video_chunk' === $action && ((float) $row['max_duration'] > 10000 || (float) $row['max_memory'] > 128)) {
                $cards[] = $this->recommendation_card('critical', $row['module'], $action, 'Max ' . $this->format_ms($row['max_duration']) . ', memory ' . $this->format_mb($row['max_memory']), 'Video upload is blocking PHP workers. Reduce chunk size, stream chunks to disk, and move final processing to a background job.', 'high');
            }
            if ('academy_load_media_curriculum' === $action && (float) $row['avg_duration'] > 2000) {
                $cards[] = $this->recommendation_card('warning', $row['module'], $action, 'Average ' . $this->format_ms($row['avg_duration']), 'Media curriculum loading is slow. Add caching and review database query indexes.', 'high');
            }
            if ('olama_oracle_run_student_years_full_sync_batch' === $action && (int) $row['count'] > 30) {
                $cards[] = $this->recommendation_card('warning', $row['module'], $action, (int) $row['count'] . ' AJAX requests in this sample', 'Oracle sync is browser-driven and generating repeated AJAX requests. Add sync lock and move full sync to backend worker/WP-CLI/systemd job.', 'high');
            }
            if ('heartbeat' === $action && (int) $row['count'] > 10) {
                $cards[] = $this->recommendation_card('info', $row['module'], $action, (int) $row['count'] . ' heartbeat requests', 'Heartbeat is active during diagnostics. Consider reducing heartbeat frequency on heavy admin pages.', 'medium');
            }
        }

        foreach ($unknown_modules as $row) {
            if ((float) $row['max_duration'] >= (float) $this->settings['slow_threshold_ms']) {
                $cards[] = $this->recommendation_card('warning', 'Unknown', $row['action_name'] ? $row['action_name'] : $row['suggested_module'], 'Unknown request reached ' . $this->format_ms($row['max_duration']), 'Unknown module generated slow requests. Create a module rule or inspect callback ownership.', 'medium');
                break;
            }
        }

        $cron = $this->slow_cron_event();
        if ($cron) {
            $cards[] = $this->recommendation_card('warning', 'WordPress Cron', 'wp-cron', 'Slow cron request reached ' . $this->format_ms($cron['elapsed_ms']), 'WP-Cron is slow. Inspect scheduled tasks and consider real system cron.', 'medium');
        }

        return $cards;
    }

    public function unknown_modules($limit = 50) {
        global $wpdb;
        $where = $this->where_clause(array("module = 'Unknown'"));
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT action_name, request_type, uri, referer, inferred_page_slug, inferred_plugin_slug, elapsed_ms, peak_mb
                FROM {$wpdb->prefix}olama_performance_logs
                {$where['sql']}
                ORDER BY id DESC
                LIMIT %d",
                array_merge($where['values'], array(1000))
            ),
            ARRAY_A
        );

        if (!$rows) {
            return array();
        }

        $classifier = new Olama_Performance_Monitor_Classifier();
        $groups     = array();

        foreach ($rows as $row) {
            $classification = $classifier->classify(
                isset($row['action_name']) ? $row['action_name'] : '',
                isset($row['uri']) ? $row['uri'] : '',
                isset($row['referer']) ? $row['referer'] : '',
                isset($row['request_type']) ? $row['request_type'] : '',
                isset($row['inferred_page_slug']) ? $row['inferred_page_slug'] : '',
                isset($row['inferred_plugin_slug']) ? $row['inferred_plugin_slug'] : ''
            );

            if ('Unknown' !== $classification['module']) {
                continue;
            }

            $suggested = $classification['suggested_module'];
            if (!$suggested && !$classification['inferred_action_prefix'] && !$classification['inferred_page_slug'] && !$classification['inferred_plugin_slug']) {
                continue;
            }

            $reason = $this->unknown_reason($classification, $row);
            $key = implode('|', array($suggested, $row['action_name'], $classification['inferred_action_prefix'], $classification['inferred_page_slug'], $classification['inferred_plugin_slug'], $reason));

            if (!isset($groups[$key])) {
                $groups[$key] = array(
                    'suggested_module'       => $suggested,
                    'confidence'             => $this->unknown_confidence($classification),
                    'reason'                 => $reason,
                    'action_name'            => $row['action_name'],
                    'inferred_action_prefix' => $classification['inferred_action_prefix'],
                    'inferred_page_slug'     => $classification['inferred_page_slug'],
                    'inferred_plugin_slug'   => $classification['inferred_plugin_slug'],
                    'count'                  => 0,
                    'max_duration'           => 0,
                    'max_memory'             => 0,
                );
            }

            $groups[$key]['count']++;
            $groups[$key]['max_duration'] = max((float) $groups[$key]['max_duration'], (float) $row['elapsed_ms']);
            $groups[$key]['max_memory']   = max((float) $groups[$key]['max_memory'], (float) $row['peak_mb']);
        }

        usort(
            $groups,
            function ($a, $b) {
                if ((int) $a['count'] === (int) $b['count']) {
                    return (float) $b['max_duration'] <=> (float) $a['max_duration'];
                }
                return (int) $b['count'] <=> (int) $a['count'];
            }
        );

        return array_slice($groups, 0, $limit);
    }

    public function module_options() {
        global $wpdb;
        $modules = $wpdb->get_col("SELECT DISTINCT module FROM {$wpdb->prefix}olama_performance_logs WHERE module <> '' ORDER BY module ASC");
        $modules = array_map(array($this, 'parent_module_name'), $modules);
        $modules = array_values(array_unique(array_filter($modules)));
        sort($modules);
        return $modules;
    }

    public function snapshot_summary() {
        $slowest_modules = $this->slowest_modules(20);
        $top_slowest     = $this->top_slowest(1);
        $critical        = $this->critical_events(1000);

        return array(
            'created_at'             => current_time('mysql'),
            'avg_duration_by_module' => wp_list_pluck($slowest_modules, 'avg_duration', 'module'),
            'max_duration_by_module' => wp_list_pluck($slowest_modules, 'max_duration', 'module'),
            'critical_event_count'   => count($critical['events']) + count($critical['repeated']),
            'top_slow_action'        => !empty($top_slowest[0]) ? $top_slowest[0]['request_label'] : '',
            'top_slow_duration'      => !empty($top_slowest[0]) ? (float) $top_slowest[0]['elapsed_ms'] : 0,
        );
    }

    public function baseline_comparison() {
        $baseline = get_option('olama_perf_baseline_snapshot', array());
        if (!is_array($baseline) || empty($baseline['summary'])) {
            return array();
        }

        $current = $this->snapshot_summary();
        return array(
            'baseline' => $baseline,
            'current'  => $current,
        );
    }

    private function sanitize_filters($filters) {
        $filters = is_array($filters) ? $filters : array();
        return array(
            'module'       => isset($filters['module']) ? sanitize_text_field($filters['module']) : '',
            'request_type' => isset($filters['request_type']) ? sanitize_key($filters['request_type']) : '',
            'severity'     => isset($filters['severity']) ? sanitize_key($filters['severity']) : '',
            'search'       => isset($filters['search']) ? sanitize_text_field($filters['search']) : '',
            'min_duration' => isset($filters['min_duration']) ? max(0, (float) $filters['min_duration']) : 0,
            'min_memory'   => isset($filters['min_memory']) ? max(0, (float) $filters['min_memory']) : 0,
            'time_range'   => isset($filters['time_range']) ? sanitize_key($filters['time_range']) : 'all',
        );
    }

    private function where_clause($extra = array(), $extra_values = array()) {
        global $wpdb;
        $clauses = array();
        $values  = array();

        if ($this->filters['module']) {
            $module = $this->parent_module_name($this->filters['module']);
            $terms = $this->module_filter_terms($module);
            $module_clauses = array();
            foreach ($terms as $term) {
                $module_clauses[] = 'module LIKE %s';
                $values[] = $wpdb->esc_like($term) . '%';
            }
            $clauses[] = '(' . implode(' OR ', $module_clauses) . ')';
        }
        if ($this->filters['request_type']) {
            $clauses[] = 'request_type = %s';
            $values[]  = $this->filters['request_type'];
        }
        if ($this->filters['search']) {
            $like = '%' . $wpdb->esc_like($this->filters['search']) . '%';
            $clauses[] = '(action_name LIKE %s OR inferred_page_slug LIKE %s OR uri LIKE %s OR referer LIKE %s)';
            array_push($values, $like, $like, $like, $like);
        }
        if ($this->filters['min_duration'] > 0) {
            $clauses[] = 'elapsed_ms >= %f';
            $values[]  = $this->filters['min_duration'];
        }
        if ($this->filters['min_memory'] > 0) {
            $clauses[] = 'peak_mb >= %f';
            $values[]  = $this->filters['min_memory'];
        }
        if ('all' !== $this->filters['time_range']) {
            $seconds = $this->time_range_seconds($this->filters['time_range']);
            if ($seconds) {
                $clauses[] = 'created_at >= %s';
                $values[]  = date('Y-m-d H:i:s', current_time('timestamp') - $seconds);
            }
        }
        if ($this->filters['severity']) {
            $clauses[] = $this->severity_sql($this->filters['severity']);
        }

        foreach ($extra as $clause) {
            $clauses[] = $clause;
        }
        foreach ($extra_values as $value) {
            $values[] = $value;
        }

        return array(
            'sql'    => $clauses ? 'WHERE ' . implode(' AND ', $clauses) : '',
            'values' => $values,
        );
    }

    private function severity_sql($severity) {
        $slow     = (float) $this->settings['slow_threshold_ms'];
        $critical = (float) $this->settings['critical_duration_ms'];
        $memory   = (float) $this->settings['memory_warning_mb'];

        if ('normal' === $severity) {
            return 'elapsed_ms < ' . $slow . ' AND peak_mb < ' . $memory;
        }
        if ('slow' === $severity) {
            return 'elapsed_ms >= ' . $slow . ' AND elapsed_ms < 3000';
        }
        if ('warning' === $severity) {
            return 'elapsed_ms >= 3000 AND elapsed_ms < ' . $critical;
        }
        if ('critical' === $severity) {
            return 'elapsed_ms >= ' . $critical;
        }
        if ('high_memory' === $severity) {
            return 'peak_mb >= ' . $memory;
        }

        return '1=1';
    }

    private function time_range_seconds($range) {
        $map = array(
            'last_5'  => 5 * MINUTE_IN_SECONDS,
            'last_15' => 15 * MINUTE_IN_SECONDS,
            'last_30' => 30 * MINUTE_IN_SECONDS,
            'hour'    => HOUR_IN_SECONDS,
        );
        return isset($map[$range]) ? $map[$range] : 0;
    }

    private function filtered_count() {
        global $wpdb;
        $where = $this->where_clause();
        $sql = "SELECT COUNT(*) FROM {$wpdb->prefix}olama_performance_logs {$where['sql']}";
        return (int) $wpdb->get_var($this->prepare_sql($sql, $where['values']));
    }

    private function total_logs() {
        global $wpdb;
        return (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}olama_performance_logs");
    }

    private function kpis($top_slowest, $top_memory, $repeated_ajax) {
        $slowest = !empty($top_slowest[0]) ? $top_slowest[0] : array();
        $memory  = !empty($top_memory[0]) ? $top_memory[0] : array();
        $modules = $this->module_counts(1);
        $severity_counts = $this->severity_counts();

        return array(
            'slowest_request' => array(
                'label'    => 'Slowest Request',
                'value'    => $slowest ? $this->format_ms($slowest['elapsed_ms']) : '0ms',
                'subtext'  => $slowest ? $slowest['module'] . ' - ' . $slowest['request_label'] : 'No requests logged',
                'severity' => $slowest ? $this->primary_severity($slowest) : 'info',
            ),
            'highest_memory' => array(
                'label'    => 'Highest Memory',
                'value'    => $memory ? $this->format_mb($memory['peak_mb']) : '0MB',
                'subtext'  => $memory ? $memory['module'] . ' - ' . $memory['request_label'] : 'No requests logged',
                'severity' => $memory && (float) $memory['peak_mb'] >= (float) $this->settings['memory_warning_mb'] ? 'warning' : 'info',
            ),
            'warnings' => array(
                'label'    => 'Warnings',
                'value'    => number_format_i18n($severity_counts['warning']),
                'subtext'  => 'Slow requests and high-memory warnings',
                'severity' => $severity_counts['warning'] > 0 ? 'warning' : 'normal',
            ),
            'critical_events' => array(
                'label'    => 'Critical',
                'value'    => number_format_i18n($severity_counts['critical']),
                'subtext'  => 'Requests over the critical duration threshold',
                'severity' => $severity_counts['critical'] > 0 ? 'critical' : 'normal',
            ),
            'most_active_module' => array(
                'label'    => 'Most Active Module',
                'value'    => !empty($modules[0]['module']) ? $modules[0]['module'] : 'None',
                'subtext'  => !empty($modules[0]) ? number_format_i18n($modules[0]['count']) . ' requests' : 'No requests logged',
                'severity' => 'info',
            ),
            'most_repeated_ajax' => array(
                'label'    => 'Most Repeated AJAX Action',
                'value'    => !empty($repeated_ajax[0]['action_name']) ? $repeated_ajax[0]['action_name'] : 'None',
                'subtext'  => !empty($repeated_ajax[0]) ? number_format_i18n($repeated_ajax[0]['count']) . ' requests' : 'No AJAX actions logged',
                'severity' => !empty($repeated_ajax[0]) && (int) $repeated_ajax[0]['count'] > 30 ? 'warning' : 'info',
            ),
            'stored_rows' => array(
                'label'    => 'Stored Rows',
                'value'    => number_format_i18n($this->total_logs()),
                'subtext'  => number_format_i18n($this->filtered_count()) . ' match current filters',
                'severity' => 'info',
            ),
        );
    }

    private function incident_summary($top_slowest, $top_memory, $repeated_ajax, $unknown_modules) {
        if (empty($top_slowest[0]) && empty($top_memory[0])) {
            return array(
                'has_issue'       => false,
                'suspected_module'=> '',
                'request_label'   => '',
                'max_duration'    => '0ms',
                'max_memory'      => '0MB',
                'reason'          => 'No major issue detected in the current sample.',
                'recommendation'  => '',
            );
        }

        $candidate = $this->incident_candidate($top_slowest, $repeated_ajax);
        if (!$candidate && !empty($top_slowest[0]) && $this->is_cron_row($top_slowest[0]) && !$this->is_critical_row($top_slowest[0])) {
            return array(
                'has_issue'        => false,
                'suspected_module' => '',
                'request_label'    => '',
                'max_duration'     => $this->format_ms($top_slowest[0]['elapsed_ms']),
                'max_memory'       => $this->format_mb($top_slowest[0]['peak_mb']),
                'reason'           => 'No major issue detected in the current sample. A single slow cron request was observed, but it was not repeated or critical.',
                'recommendation'   => '',
            );
        }
        $slowest = $candidate ? $candidate : (!empty($top_memory[0]) ? $top_memory[0] : $top_slowest[0]);
        $reason = $candidate ? 'This request has the strongest diagnostic score in the current sample.' : 'This request is the strongest remaining signal in the current sample.';
        if ((float) $slowest['peak_mb'] >= (float) $this->settings['memory_warning_mb']) {
            $reason .= ' It also crossed the high-memory threshold.';
        }

        $recommendation = 'Start with the highlighted request and inspect the module callback, database queries, and repeated AJAX pattern.';
        foreach ($this->recommendations($repeated_ajax, $unknown_modules) as $card) {
            if ($card['affected_module'] !== $slowest['module'] || $card['detected_pattern'] !== $slowest['request_label']) {
                continue;
            }
            $recommendation = $card['suggested_fix'];
            break;
        }

        return array(
            'has_issue'        => (float) $slowest['elapsed_ms'] >= (float) $this->settings['slow_threshold_ms'] || (float) $slowest['peak_mb'] >= (float) $this->settings['memory_warning_mb'],
            'suspected_module' => $slowest['module'],
            'request_label'    => $slowest['request_label'],
            'max_duration'     => $this->format_ms($slowest['elapsed_ms']),
            'max_memory'       => $this->format_mb($slowest['peak_mb']),
            'reason'           => $reason,
            'recommendation'   => $recommendation,
        );
    }

    private function request_type_distribution() {
        global $wpdb;
        $where = $this->where_clause();
        return $wpdb->get_results(
            $this->prepare_sql("SELECT request_type, COUNT(*) AS count FROM {$wpdb->prefix}olama_performance_logs {$where['sql']} GROUP BY request_type ORDER BY count DESC", $where['values']),
            ARRAY_A
        );
    }

    private function timeline() {
        global $wpdb;
        $where = $this->where_clause();
        return $wpdb->get_results(
            $this->prepare_sql(
                "SELECT created_at, elapsed_ms, module, action_name, inferred_page_slug, request_type, uri
                FROM {$wpdb->prefix}olama_performance_logs
                {$where['sql']}
                ORDER BY created_at ASC, id ASC
                LIMIT 60",
                $where['values']
            ),
            ARRAY_A
        );
    }

    private function module_counts($limit) {
        global $wpdb;
        $where = $this->where_clause();
        $rows = $wpdb->get_results(
            $this->prepare_sql(
                "SELECT module FROM {$wpdb->prefix}olama_performance_logs {$where['sql']}",
                $where['values']
            ),
            ARRAY_A
        );

        $groups = array();
        foreach ($rows as $row) {
            $module = $this->parent_module_name($row['module']);
            if (!isset($groups[$module])) {
                $groups[$module] = array('module' => $module, 'count' => 0);
            }
            $groups[$module]['count']++;
        }
        usort($groups, function ($a, $b) {
            return (int) $b['count'] <=> (int) $a['count'];
        });

        return array_slice($groups, 0, $limit);
    }

    private function slow_cron_event() {
        global $wpdb;
        $where = $this->where_clause(array("(request_type = 'cron' OR uri LIKE '%wp-cron.php%')", 'elapsed_ms >= %f'), array((float) $this->settings['slow_threshold_ms']));
        return $wpdb->get_row(
            $wpdb->prepare(
                "SELECT * FROM {$wpdb->prefix}olama_performance_logs {$where['sql']} ORDER BY elapsed_ms DESC LIMIT 1",
                $where['values']
            ),
            ARRAY_A
        );
    }

    private function recommendation_card($severity, $module, $pattern, $evidence, $fix, $confidence) {
        return array(
            'severity'         => $severity,
            'affected_module'  => $module,
            'detected_pattern' => $pattern,
            'evidence'         => $evidence,
            'suggested_fix'    => $fix,
            'confidence'       => $confidence,
        );
    }

    private function decorate_rows($rows) {
        foreach ($rows as &$row) {
            $row['module']          = $this->parent_module_name($row['module']);
            $row['request_label']   = $this->request_label($row);
            $row['severity_badges'] = $this->severity_badges($row);
            $row['primary_severity']= $this->primary_severity($row);
        }
        return $rows;
    }

    private function request_label($row) {
        if (!empty($row['action_name'])) {
            return $row['action_name'];
        }
        if (!empty($row['inferred_page_slug'])) {
            return $row['inferred_page_slug'];
        }
        if (!empty($row['request_type']) && 'cron' === $row['request_type']) {
            return 'wp-cron';
        }
        if (!empty($row['uri'])) {
            $path = wp_parse_url($row['uri'], PHP_URL_PATH);
            if ($path) {
                return $path;
            }
        }
        return '';
    }

    private function severity_badges($row) {
        $badges = array();
        $elapsed = (float) $row['elapsed_ms'];
        $peak    = (float) $row['peak_mb'];
        $slow    = (float) $this->settings['slow_threshold_ms'];
        $critical= (float) $this->settings['critical_duration_ms'];
        $memory  = (float) $this->settings['memory_warning_mb'];

        if ($elapsed < $slow) {
            $badges[] = 'Normal';
        } elseif ($elapsed < 3000) {
            $badges[] = 'Slow';
        } elseif ($elapsed < $critical) {
            $badges[] = 'Warning';
        } else {
            $badges[] = 'Critical';
        }

        if ($peak >= $memory) {
            $badges[] = 'High Memory';
        }

        return $badges;
    }

    private function primary_severity($row) {
        $badges = isset($row['severity_badges']) ? $row['severity_badges'] : $this->severity_badges($row);
        if (in_array('Critical', $badges, true)) {
            return 'critical';
        }
        if (in_array('Warning', $badges, true) || in_array('High Memory', $badges, true)) {
            return 'warning';
        }
        if (in_array('Slow', $badges, true)) {
            return 'slow';
        }
        return 'normal';
    }

    private function unknown_reason($classification, $row) {
        if (!empty($classification['inferred_plugin_slug'])) {
            return 'Detected from plugin callback file';
        }
        if (!empty($classification['inferred_page_slug'])) {
            return !empty($row['referer']) ? 'Detected from referrer page slug' : 'Detected from admin page slug';
        }
        if (!empty($classification['inferred_action_prefix'])) {
            return 'Detected from AJAX action prefix';
        }
        return 'Detected from request metadata';
    }

    private function unknown_confidence($classification) {
        if (!empty($classification['inferred_plugin_slug'])) {
            return 'high';
        }
        if (!empty($classification['inferred_page_slug'])) {
            return 'medium';
        }
        if (!empty($classification['inferred_action_prefix'])) {
            return 'medium';
        }
        return 'low';
    }

    private function format_ms($value) {
        return number_format_i18n((float) $value, 2) . 'ms';
    }

    private function format_mb($value) {
        return number_format_i18n((float) $value, 2) . 'MB';
    }

    private function prepare_sql($sql, $values) {
        global $wpdb;
        if (empty($values)) {
            return $sql;
        }
        return $wpdb->prepare($sql, $values);
    }

    private function parent_module_name($module) {
        $module = trim((string) $module);
        $lower  = strtolower($module);

        if (0 === strpos($lower, 'olama oracle sync') || 0 === strpos($lower, 'olama-oracle-sync')) {
            return 'Olama Oracle Sync';
        }
        if (0 === strpos($lower, 'olama core') || 0 === strpos($lower, 'olama-core')) {
            return 'Olama Core';
        }
        if (0 === strpos($lower, 'olama exam') || 0 === strpos($lower, 'olama-exam')) {
            return 'Olama Exam';
        }
        if (0 === strpos($lower, 'olama school') || 0 === strpos($lower, 'olama-school')) {
            return 'Olama School';
        }
        if (false !== strpos($lower, 'academy media library') || false !== strpos($lower, 'academy-media-library') || 0 === strpos($lower, 'academy-')) {
            return 'Academy Media Library';
        }
        if (0 === strpos($lower, 'wordpress cron') || false !== strpos($lower, 'wp-cron')) {
            return 'WordPress Cron';
        }

        return $module ? $module : 'Unknown';
    }

    private function module_filter_terms($module) {
        $terms = array($module);
        $map = array(
            'Olama Oracle Sync'     => 'olama-oracle-sync',
            'Olama Core'            => 'olama-core',
            'Olama Exam'            => 'olama-exam',
            'Olama School'          => 'olama-school',
            'Academy Media Library' => 'academy-media-library',
            'WordPress Cron'        => 'wp-cron',
        );

        if (isset($map[$module])) {
            $terms[] = $map[$module];
        }

        return array_values(array_unique($terms));
    }

    private function normalize_group_modules($rows, $limit) {
        $groups = array();
        foreach ($rows as $row) {
            $module = $this->parent_module_name($row['module']);
            $key = $row['action_name'] . '|' . $module;
            if (!isset($groups[$key])) {
                $row['module'] = $module;
                $groups[$key] = $row;
                continue;
            }
            $current_count = (int) $groups[$key]['count'];
            $row_count = (int) $row['count'];
            $new_count = $current_count + $row_count;
            $groups[$key]['count'] = $new_count;
            $groups[$key]['max_duration'] = max((float) $groups[$key]['max_duration'], (float) $row['max_duration']);
            $groups[$key]['max_memory'] = max((float) $groups[$key]['max_memory'], (float) $row['max_memory']);
            $groups[$key]['avg_duration'] = (($groups[$key]['avg_duration'] * $current_count) + ($row['avg_duration'] * $row_count)) / $new_count;
            $groups[$key]['avg_memory'] = (($groups[$key]['avg_memory'] * $current_count) + ($row['avg_memory'] * $row_count)) / $new_count;
        }
        usort($groups, function ($a, $b) {
            if ((int) $a['count'] === (int) $b['count']) {
                return (float) $b['max_duration'] <=> (float) $a['max_duration'];
            }
            return (int) $b['count'] <=> (int) $a['count'];
        });

        return array_slice($groups, 0, $limit);
    }

    private function severity_counts() {
        global $wpdb;
        $where = $this->where_clause();
        $rows = $wpdb->get_results(
            $this->prepare_sql(
                "SELECT elapsed_ms, peak_mb FROM {$wpdb->prefix}olama_performance_logs {$where['sql']}",
                $where['values']
            ),
            ARRAY_A
        );
        $counts = array('warning' => 0, 'critical' => 0);
        foreach ($rows as $row) {
            $badges = $this->severity_badges($row);
            if (in_array('Critical', $badges, true)) {
                $counts['critical']++;
            } elseif (in_array('Warning', $badges, true) || in_array('High Memory', $badges, true) || in_array('Slow', $badges, true)) {
                $counts['warning']++;
            }
        }
        return $counts;
    }

    private function incident_candidate($rows, $repeated_ajax) {
        $repeat_counts = wp_list_pluck($repeated_ajax, 'count', 'action_name');
        $cron_count = 0;
        foreach ($rows as $row) {
            if ($this->is_cron_row($row)) {
                $cron_count++;
            }
        }
        $best = null;
        $best_score = 0;

        foreach ($rows as $row) {
            $is_cron = $this->is_cron_row($row);
            $is_critical = $this->is_critical_row($row);
            $repeats = !empty($row['action_name']) && isset($repeat_counts[$row['action_name']]) ? (int) $repeat_counts[$row['action_name']] : 1;

            if ($is_cron && !$is_critical && $cron_count < 2 && $repeats < 2) {
                continue;
            }

            $score = (float) $row['elapsed_ms'] + ((float) $row['peak_mb'] * 20) + ($repeats * 250);
            if ($is_cron) {
                $score *= 0.55;
            }

            if ($score > $best_score) {
                $best = $row;
                $best_score = $score;
            }
        }

        return $best;
    }

    private function is_cron_row($row) {
        return (!empty($row['request_type']) && 'cron' === $row['request_type']) || false !== strpos((string) $row['uri'], 'wp-cron.php');
    }

    private function is_critical_row($row) {
        return (float) $row['elapsed_ms'] >= (float) $this->settings['critical_duration_ms'] || (float) $row['peak_mb'] >= (float) $this->settings['memory_warning_mb'];
    }
}
