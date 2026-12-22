<?php

if (!defined('ABSPATH')) {
    exit;
}

class Olama_Performance_Monitor_Admin {
    private $classifier;
    private $messages = array();

    public function __construct(Olama_Performance_Monitor_Classifier $classifier) {
        $this->classifier = $classifier;
    }

    public function init() {
        Olama_Overview::boot();
        add_action('admin_menu', array($this, 'register_menu'));
        add_action('admin_init', array($this, 'handle_actions'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_assets'));
    }

    public function register_menu() {
        global $menu;
        $has_tools = false;

        foreach ((array) $menu as $item) {
            if (!empty($item[2]) && 'olama-tools' === $item[2]) {
                $has_tools = true;
                break;
            }
        }

        if (!$has_tools) {
            add_menu_page('Olama Tools', 'Olama Tools', 'olama_access_tools', 'olama-tools', array($this, 'render_page'), 'dashicons-performance', 58);
        }

        add_submenu_page('olama-tools', 'Performance Monitor', 'Performance Monitor', 'olama_access_tools', 'olama-tools', array($this, 'render_page'));
        add_submenu_page(null, 'Performance Monitor', 'Performance Monitor', 'olama_access_tools', 'olama-performance-monitor', array($this, 'render_page'));
    }

    public function enqueue_assets($hook_suffix) {
        $page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
        if (!in_array($page, array('olama-tools', 'olama-performance-monitor'), true)) {
            return;
        }

        wp_enqueue_style('olama-performance-monitor-admin', OLAMA_PERF_URL . 'assets/admin.css', array(), OLAMA_PERF_VERSION);
    }

    public function handle_actions() {
        if (!current_user_can('olama_access_tools') || empty($_POST['olama_perf_action'])) {
            return;
        }

        check_admin_referer('olama_perf_action');

        $action = sanitize_key(wp_unslash($_POST['olama_perf_action']));

        if ('notifications'===$action && current_user_can('manage_options')) {
            $result=Olama_Notification_Admin::handle(wp_unslash($_POST));
            $this->redirect_with_message('','notifications',['result'=>$result]);
        }
        if ('review_alert' === $action && current_user_can('manage_options')) {
            Olama_Alerts::transition(sanitize_key($_POST['finding'] ?? ''),absint($_POST['stamp'] ?? 0),sanitize_text_field($_POST['state'] ?? ''));
            $this->redirect_with_message('','actions');
        }
        if ('mark' === $action && current_user_can('manage_options')) {
            $label=mb_substr(sanitize_text_field(wp_unslash($_POST['label'] ?? '')),0,100);
            if ($label!=='') {
                $changes=get_option('olama_ops_changes',[]);
                array_unshift($changes,[time(),$label,'','Manual marker']);
                update_option('olama_ops_changes',array_slice($changes,0,30),false);
            }
            $this->redirect_with_message('settings_saved','compare');
        }
        if ('ops' === $action && current_user_can('manage_options')) {
            Olama_Diagnostics::save($_POST);
            if (isset($_POST['record']) && !get_option('olama_ops_record')) update_option('olama_ops_enabled_since',time(),false);
            foreach (['record'] as $key) {
                update_option('olama_ops_'.$key, isset($_POST[$key]) ? 1 : 0, true);
            }
            $this->redirect_with_message('settings_saved','settings');
        } elseif ('protect' === $action && current_user_can('manage_options')) {
            update_option('olama_ops_protect', empty($_POST['enable']) ? 0 : time()+3600,true);
            $this->redirect_with_message('settings_saved','settings');
        } elseif ('start' === $action) {
            Olama_Performance_Monitor_Logger::start(isset($_POST['minutes']) ? absint($_POST['minutes']) : 15);
            $this->redirect_with_message('monitor_started');
        } elseif ('stop' === $action) {
            Olama_Performance_Monitor_Logger::stop();
            $this->redirect_with_message('monitor_stopped');
        } elseif ('clear_logs' === $action) {
            $this->clear_logs();
            $this->redirect_with_message('logs_cleared');
        } elseif ('clear_cache' === $action) {
            $this->classifier->clear_cache();
            $this->redirect_with_message('cache_cleared');
        } elseif ('clear_start_15' === $action) {
            $this->clear_logs();
            $this->classifier->clear_cache();
            Olama_Performance_Monitor_Logger::start(15);
            $this->redirect_with_message('clear_start_15');
        } elseif ('reclassify_logs' === $action) {
            $updated = $this->reclassify_existing_logs();
            $this->redirect_with_message('logs_reclassified', '', array('updated' => $updated));
        } elseif ('save_baseline' === $action) {
            $this->save_baseline_snapshot();
            $this->redirect_with_message('baseline_saved','dashboard');
        } elseif ('save_settings' === $action) {
            $this->save_settings();
            $this->redirect_with_message('settings_saved','settings');
        } elseif ('save_rule' === $action) {
            $created = $this->save_rule();
            $this->redirect_with_message($created ? 'rule_created' : 'rule_saved', 'rules');
        } elseif ('delete_rule' === $action) {
            $this->delete_rule();
            $this->redirect_with_message('rule_deleted', 'rules');
        } elseif ('toggle_rule' === $action) {
            $this->toggle_rule();
            $this->redirect_with_message('rule_updated', 'rules');
        } elseif ('test_rule' === $action) {
            $matches = $this->test_rule();
            $this->redirect_with_message('rule_tested', 'rules', array('matches' => $matches));
        } elseif ('create_rule_from_candidate' === $action) {
            $this->create_rule_from_candidate();
            $this->redirect_with_message('rule_created', 'unknown');
        }
    }

    public function render_page() {
        if (!current_user_can('olama_access_tools')) {
            wp_die(esc_html__('You do not have permission to access this page.', 'olama-performance-monitor'));
        }

        $tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'overview';
        if (!in_array($tab, array('overview','exams','incidents','actions','daily','health','traffic','database','compare','cloudflare','settings','notifications','dashboard','rules','unknown'), true)) {
            $tab = 'overview';
        }

        echo '<div class="wrap olama-perf-admin">';
        $recording = get_option('olama_ops_record');
        echo '<header class="opm-heading"><span class="opm-mark" aria-hidden="true"><svg viewBox="0 0 32 32" width="32" height="32"><path d="M2 17h6l5-12 6 22 5-14 2 4h4" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg></span>';
        echo '<h1>Olama Performance Monitor</h1><span class="opm-version">v'.esc_html(OLAMA_PERF_VERSION).'</span>';
        echo '<span class="opm-recording '.($recording?'is-active':'').'">Background recording '.($recording?'on':'off').'</span></header>';
        $this->render_notice();
        $this->render_tabs($tab);

        if (current_user_can('manage_options') && !Olama_Notifications::settings()['enabled']) {
            echo '<div class="notice notice-warning inline"><p>Monitor emails are off by default after the safety update. Local incident history remains available. <a href="'.esc_url(Olama_Alerts::link('notifications')).'">Review notifications</a></p></div>';
        }
        if ('notifications' === $tab) {
            Olama_Notification_Admin::render();
        } elseif ('settings' === $tab) {
            $this->render_settings();
        } elseif (in_array($tab,['actions','daily'],true)) {
            Olama_Briefing::page($tab);
        } elseif (in_array($tab,['overview','exams','incidents'],true)) {
            Olama_Overview::render($tab);
        } elseif (in_array($tab,['health','traffic','database','compare','cloudflare'],true)) {
            Olama_Insights::render($tab);
        } elseif ('rules' === $tab) {
            $this->render_rules_tab();
        } elseif ('unknown' === $tab) {
            $this->render_unknown_tab();
        } else {
            $this->render_dashboard_tab();
        }

        echo '</div>';
    }

    private function render_dashboard_tab() {
        $state    = Olama_Performance_Monitor_Logger::get_state();
        $settings = Olama_Performance_Monitor_Logger::get_settings();
        $enabled  = Olama_Performance_Monitor_Logger::is_currently_enabled();
        $filters  = $this->dashboard_filters();
        $analyzer = new Olama_Performance_Monitor_Analyzer($filters);
        $report   = $analyzer->report();
        $cpu_ready = Olama_Performance_Monitor_Activator::maybe_upgrade();

        echo '<p>Request statistics use retained rows and report filters. Session and CPU panels use their own capture windows. Continuous recording includes sampled traffic.</p>';
        $this->post_button('Save Current Summary as Baseline', 'save_baseline', array(), 'button');
        echo '<a class="button" href="' . esc_url(wp_nonce_url(admin_url('admin-post.php?action=olama_perf_export&format=csv'), 'olama_perf_export')) . '">Export CSV</a>';
        echo '<a class="button" href="' . esc_url(wp_nonce_url(admin_url('admin-post.php?action=olama_perf_export&format=json'), 'olama_perf_export')) . '">Export JSON</a>';
        $this->render_kpi_cards($report['kpis']);
        $this->render_session_summary($state, $report['total_logs'], $cpu_ready);
        $this->render_capture_cpu($analyzer, $state, $cpu_ready);
        $this->render_incident_summary($report['incident_summary']);
        $this->render_baseline_comparison($report['baseline']);
        $this->render_filter_bar($report['filters'], $report['module_options']);
        $this->render_charts_grid($report);
        $this->render_recommendations($report['recommendations']);

        $this->render_log_table('Top Slowest Requests', $report['top_slowest']);
        $this->render_log_table('Top Memory Consumers', $report['top_memory']);
        $this->render_group_table('Most Repeated AJAX Actions', $report['repeated_ajax'], array('action_name', 'module', 'count', 'avg_duration', 'max_duration', 'avg_memory', 'max_memory'));
        $this->render_group_table('Slowest Modules', $report['slowest_modules'], array('module', 'count', 'avg_duration', 'max_duration', 'total_duration'));
        $this->render_critical_events($report['critical_events']);
        $this->render_unknown_table($report['unknown_modules'], false);
    }

    private function render_settings() {
        $settings = Olama_Performance_Monitor_Logger::get_settings();
        Olama_Overview::settings();
        echo '<section class="olama-perf-panel"><h2>Request thresholds and storage</h2>';
        echo '<form method="post" class="olama-perf-settings">';
        wp_nonce_field('olama_perf_action');
        echo '<input type="hidden" name="olama_perf_action" value="save_settings">';
        $this->number_field('Slow request (ms)', 'slow_threshold_ms', $settings['slow_threshold_ms']);
        $this->number_field('Memory warning (MB)', 'memory_warning_mb', $settings['memory_warning_mb']);
        $this->number_field('Critical request (ms)', 'critical_duration_ms', $settings['critical_duration_ms']);
        $this->number_field('Rows to retain', 'retention_limit', $settings['retention_limit']);
        submit_button('Save Settings', 'secondary', 'submit', false);
        echo '</form>';
        echo '</section>';

        echo '<details class="olama-perf-panel"><summary>Log maintenance</summary><div class="olama-perf-actions">';
        $this->post_button('Clear logs', 'clear_logs', array(), 'button');
        $this->post_button('Clear Detection Cache', 'clear_cache', array(), 'button');
        $this->post_button('Reclassify Existing Logs', 'reclassify_logs', array(), 'button');
        $this->post_button('Clear and Start 15-minute Diagnostic', 'clear_start_15', array(), 'button button-primary');
        echo '</div></details>';
    }

    private function render_rules_tab() {
        global $wpdb;
        $editing_id = isset($_GET['edit_rule']) ? absint($_GET['edit_rule']) : 0;
        $editing    = $editing_id ? $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}olama_performance_module_rules WHERE id = %d", $editing_id), ARRAY_A) : array();
        $rules      = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}olama_performance_module_rules ORDER BY priority ASC, id ASC", ARRAY_A);

        echo '<section class="olama-perf-panel"><h2>' . esc_html($editing ? 'Edit Module Rule' : 'Add Module Rule') . '</h2>';
        echo '<p class="description">Use rules to teach the monitor how to classify new modules. Examples: <code>action_prefix</code> = <code>olama_transport_</code>, <code>page_slug</code> = <code>olama-transport</code>, <code>uri_contains</code> = <code>academy-media-library</code>.</p>';
        $this->rule_form($editing);
        echo '<div class="olama-perf-actions olama-perf-rule-tools">';
        $this->post_button('Reclassify Existing Logs', 'reclassify_logs', array(), 'button');
        echo '</div>';
        echo '</section>';

        echo '<section class="olama-perf-panel"><h2>Existing Rules</h2>';
        if (!$rules) {
            echo '<p>No module rules yet.</p></section>';
            return;
        }

        echo '<table class="widefat striped"><thead><tr><th>Module</th><th>Match Type</th><th>Match Value</th><th>Priority</th><th>Status</th><th>Recent Matches</th><th>Actions</th></tr></thead><tbody>';
        foreach ($rules as $rule) {
            echo '<tr>';
            echo '<td>' . esc_html($rule['module_name']) . '</td>';
            echo '<td>' . esc_html($rule['match_type']) . '</td>';
            echo '<td><code>' . esc_html($rule['match_value']) . '</code></td>';
            echo '<td>' . esc_html($rule['priority']) . '</td>';
            echo '<td>' . esc_html($rule['is_enabled'] ? 'Enabled' : 'Disabled') . '</td>';
            echo '<td>' . esc_html(number_format_i18n($this->recent_rule_matches($rule))) . '</td>';
            echo '<td class="olama-perf-inline-actions">';
            echo '<a class="button button-small" href="' . esc_url(add_query_arg(array('tab' => 'rules', 'edit_rule' => $rule['id']))) . '">Edit</a>';
            $this->post_button('Test Rule', 'test_rule', array('rule_id' => $rule['id']), 'button button-small');
            $this->post_button($rule['is_enabled'] ? 'Disable' : 'Enable', 'toggle_rule', array('rule_id' => $rule['id']), 'button button-small');
            $this->post_button('Delete', 'delete_rule', array('rule_id' => $rule['id']), 'button button-small');
            echo '</td></tr>';
        }
        echo '</tbody></table></section>';
    }

    private function render_unknown_tab() {
        $unknown = (new Olama_Performance_Monitor_Analyzer())->unknown_modules(100);
        echo '<section class="olama-perf-panel"><h2>Unknown Modules</h2>';
        $this->render_unknown_table($unknown, true);
        echo '</section>';
    }

    private function render_tabs($active) {
        $tabs = array(
            'overview' => 'Overview',
            'health'=>'Server health', 'traffic'=>'Traffic', 'database'=>'Database',
            'compare'=>'Compare', 'cloudflare'=>'Cloudflare',
            'exams' => 'Exam monitor',
            'incidents' => 'Incidents', 'actions'=>'Action Center', 'daily'=>'Daily reviews',
            'dashboard' => 'Technical report',
            'settings' => 'Settings', 'notifications'=>'Notifications',
            'rules'     => 'Module rules',
            'unknown'   => 'Unknown modules',
        );
        $sections = [
            ['Overview','dashboard',['overview']],
            ['Monitoring','chart-area',['health','traffic','database','cloudflare']],
            ['Exams','welcome-learn-more',['exams']],
            ['Reports','media-document',['actions','incidents','daily','compare','dashboard']],
            ['Settings','admin-generic',['settings','notifications','rules','unknown']],
        ];
        $url = static function ($tab) {
            return esc_url(add_query_arg(['page'=>'olama-performance-monitor','tab'=>$tab],admin_url('admin.php')));
        };
        echo '<nav class="opm-nav" aria-label="Performance monitor">';
        foreach ($sections as [$title,$icon,$pages]) {
            $selected = in_array($active,$pages,true);
            if ($selected) $children = $pages;
            echo '<a '.($selected?'aria-current="true" ':'').'href="'.$url($pages[0]).'">';
            echo '<span aria-hidden="true" class="dashicons dashicons-'.esc_attr($icon).'"></span>'.esc_html($title).'</a>';
        }
        echo '</nav>';
        if (count($children)>1) {
            $tabs['settings']='General';
            echo '<nav class="opm-subnav" aria-label="Section pages">';
            foreach ($children as $page) {
                echo '<a '.($active===$page?'aria-current="page" ':'').'href="'.$url($page).'">'.esc_html($tabs[$page]).'</a>';
            }
            echo '</nav>';
        }
    }

    private function render_kpi_cards($kpis) {
        echo '<section class="olama-perf-kpis" aria-label="Performance summary">';
        foreach ($kpis as $card) {
            echo '<article class="olama-perf-kpi is-' . esc_attr($card['severity']) . '">';
            echo '<span class="olama-perf-kpi-label">' . esc_html($card['label']) . '</span>';
            echo '<strong>' . esc_html($card['value']) . '</strong>';
            echo '<span class="olama-perf-kpi-subtext">' . esc_html($card['subtext']) . '</span>';
            echo '</article>';
        }
        echo '</section>';
    }

    private function render_incident_summary($summary) {
        echo '<section class="olama-perf-panel olama-perf-incident ' . ($summary['has_issue'] ? 'has-issue' : 'is-clear') . '">';
        echo '<h2>Incident Summary</h2>';
        if (empty($summary['has_issue'])) {
            echo '<p class="olama-perf-lead">No major issue detected in the current sample.</p>';
            echo '</section>';
            return;
        }
        echo '<p class="olama-perf-lead">Module to investigate: <strong>' . esc_html($summary['suspected_module']) . '</strong>.</p>';
        echo '<p>The highlighted request was <code>' . esc_html($summary['request_label']) . '</code>, taking <strong>' . esc_html($summary['max_duration']) . '</strong> and <strong>' . esc_html($summary['max_memory']) . '</strong> peak memory.</p>';
        echo '<p><strong>Reason:</strong> ' . esc_html($summary['reason']) . '</p>';
        echo '<p><strong>Recommendation:</strong> ' . esc_html($summary['recommendation']) . '</p>';
        echo '</section>';
    }

    private function render_baseline_comparison($comparison) {
        if (empty($comparison['baseline']['summary'])) {
            return;
        }

        $baseline = $comparison['baseline']['summary'];
        $current  = $comparison['current'];
        echo '<section class="olama-perf-panel"><h2>Compare with Baseline</h2>';
        echo '<p>Baseline: <strong>' . esc_html($comparison['baseline']['name']) . '</strong> saved at ' . esc_html($comparison['baseline']['created_at']) . '.</p>';
        echo '<div class="olama-perf-compare-grid">';
        $this->render_compare_item('Critical Events', isset($baseline['critical_event_count']) ? $baseline['critical_event_count'] : 0, $current['critical_event_count']);
        $this->render_compare_item('Top Slow Action', isset($baseline['top_slow_action']) ? $baseline['top_slow_action'] : '', $current['top_slow_action']);
        $this->render_compare_item('Top Slow Duration', $this->ms(isset($baseline['top_slow_duration']) ? $baseline['top_slow_duration'] : 0), $this->ms($current['top_slow_duration']));
        echo '</div>';
        echo '</section>';
    }

    private function render_compare_item($label, $before, $after) {
        echo '<div class="olama-perf-compare-item"><span>' . esc_html($label) . '</span><strong>' . esc_html($before) . '</strong><span>Now</span><strong>' . esc_html($after) . '</strong></div>';
    }

    private function render_filter_bar($filters, $modules) {
        $request_types = array('' => 'All types', 'ajax' => 'AJAX', 'admin' => 'Admin', 'frontend' => 'Frontend', 'rest' => 'REST', 'cron' => 'Cron');
        $severities = array('' => 'All severity', 'normal' => 'Normal', 'slow' => 'Slow', 'warning' => 'Warning', 'critical' => 'Critical', 'high_memory' => 'High Memory');
        $ranges = array('all' => 'All time', 'last_5' => 'Last 5 minutes', 'last_15' => 'Last 15 minutes', 'last_30' => 'Last 30 minutes', 'hour' => 'Last hour');

        echo '<section class="olama-perf-panel"><h2>Filters</h2>';
        echo '<form method="get" class="olama-perf-filter-bar">';
        echo '<input type="hidden" name="tab" value="dashboard"><input type="hidden" name="page" value="olama-performance-monitor">';
        echo '<label>Module<select name="module"><option value="">All modules</option>';
        foreach ($modules as $module) {
            echo '<option value="' . esc_attr($module) . '" ' . selected($filters['module'], $module, false) . '>' . esc_html($module) . '</option>';
        }
        echo '</select></label>';
        $this->select_field('Request type', 'request_type', $filters['request_type'], $request_types);
        $this->select_field('Severity', 'severity', $filters['severity'], $severities);
        echo '<label>Action/request search<input type="search" name="search" value="' . esc_attr($filters['search']) . '"></label>';
        echo '<label>Minimum duration<input type="number" step="100" min="0" name="min_duration" value="' . esc_attr($filters['min_duration']) . '"></label>';
        echo '<label>Minimum memory<input type="number" step="1" min="0" name="min_memory" value="' . esc_attr($filters['min_memory']) . '"></label>';
        $this->select_field('Time range', 'time_range', $filters['time_range'], $ranges);
        echo '<div class="olama-perf-filter-actions"><button type="submit" class="button button-primary">Apply Filters</button><a class="button" href="' . esc_url(admin_url('admin.php?page=olama-performance-monitor')) . '">Reset</a></div>';
        echo '</form></section>';
    }

    private function render_charts_grid($report) {
        echo '<section class="olama-perf-charts">';
        $this->render_bar_chart('Slowest Modules', $report['slowest_modules'], 'module', 'avg_duration', 'max_duration', 'Average duration', 'ms');
        $this->render_bar_chart('Most Repeated AJAX Actions', $report['repeated_ajax'], 'action_name', 'count', 'avg_duration', 'Count', '');
        $this->render_memory_chart('Memory Consumers', $report['top_memory']);
        $this->render_distribution_chart('Request Type Distribution', $report['type_distribution']);
        $this->render_timeline_chart('Timeline', $report['timeline']);
        echo '</section>';
    }

    private function render_bar_chart($title, $rows, $label_key, $value_key, $secondary_key, $value_label, $suffix) {
        echo '<section class="olama-perf-panel olama-perf-chart"><h2>' . esc_html($title) . '</h2>';
        if (!$rows) {
            echo '<p>No chart data yet.</p></section>';
            return;
        }
        $max = 0;
        foreach (array_slice($rows, 0, 8) as $row) {
            $max = max($max, (float) $row[$value_key]);
        }
        foreach (array_slice($rows, 0, 8) as $row) {
            $value = (float) $row[$value_key];
            $width = $max > 0 ? max(2, ($value / $max) * 100) : 0;
            $secondary = isset($row[$secondary_key]) ? $row[$secondary_key] : '';
            echo '<div class="olama-perf-bar-row" title="' . esc_attr($value_label . ': ' . $value . $suffix . ' / Secondary: ' . $secondary) . '">';
            echo '<span class="olama-perf-bar-label">' . esc_html($row[$label_key]) . '</span>';
            echo '<span class="olama-perf-bar-track"><span style="width:' . esc_attr($width) . '%"></span></span>';
            echo '<strong>' . esc_html(number_format_i18n($value, 1) . $suffix) . '</strong>';
            echo '</div>';
        }
        echo '</section>';
    }

    private function render_memory_chart($title, $rows) {
        echo '<section class="olama-perf-panel olama-perf-chart"><h2>' . esc_html($title) . '</h2>';
        if (!$rows) {
            echo '<p>No memory data yet.</p></section>';
            return;
        }
        $max = 0;
        foreach (array_slice($rows, 0, 8) as $row) {
            $max = max($max, (float) $row['peak_mb']);
        }
        foreach (array_slice($rows, 0, 8) as $row) {
            $width = $max > 0 ? max(2, ((float) $row['peak_mb'] / $max) * 100) : 0;
            echo '<div class="olama-perf-bar-row">';
            echo '<span class="olama-perf-bar-label">' . esc_html($row['request_label']) . '</span>';
            echo '<span class="olama-perf-bar-track"><span style="width:' . esc_attr($width) . '%"></span></span>';
            echo '<strong>' . esc_html($this->mb($row['peak_mb'])) . '</strong>';
            echo '</div>';
        }
        echo '</section>';
    }

    private function render_distribution_chart($title, $rows) {
        $total = 0;
        foreach ($rows as $row) {
            $total += (int) $row['count'];
        }
        echo '<section class="olama-perf-panel olama-perf-chart"><h2>' . esc_html($title) . '</h2>';
        if (!$rows || !$total) {
            echo '<p>No request type data yet.</p></section>';
            return;
        }
        echo '<div class="olama-perf-segmented">';
        foreach ($rows as $row) {
            $width = ((int) $row['count'] / $total) * 100;
            echo '<span class="type-' . esc_attr($row['request_type']) . '" style="width:' . esc_attr($width) . '%" title="' . esc_attr($row['request_type'] . ': ' . $row['count']) . '"></span>';
        }
        echo '</div><div class="olama-perf-legend">';
        foreach ($rows as $row) {
            echo '<span><i class="type-' . esc_attr($row['request_type']) . '"></i>' . esc_html($row['request_type'] . ' (' . $row['count'] . ')') . '</span>';
        }
        echo '</div></section>';
    }

    private function render_timeline_chart($title, $rows) {
        echo '<section class="olama-perf-panel olama-perf-chart"><h2>' . esc_html($title) . '</h2>';
        if (!$rows) {
            echo '<p>No timeline data yet.</p></section>';
            return;
        }
        $max = 0;
        foreach ($rows as $row) {
            $max = max($max, (float) $row['elapsed_ms']);
        }
        echo '<div class="olama-perf-timeline">';
        foreach ($rows as $row) {
            $height = $max > 0 ? max(4, ((float) $row['elapsed_ms'] / $max) * 100) : 4;
            $label = !empty($row['action_name']) ? $row['action_name'] : (!empty($row['inferred_page_slug']) ? $row['inferred_page_slug'] : $row['request_type']);
            echo '<span style="height:' . esc_attr($height) . '%" title="' . esc_attr($row['created_at'] . ' - ' . $label . ' - ' . $this->ms($row['elapsed_ms'])) . '"></span>';
        }
        echo '</div></section>';
    }

    private function render_session_summary($state, $total_logs, $cpu_ready) {
        $started = !empty($state['started_at']) ? (int) $state['started_at'] : 0;
        $expires = !empty($state['expires_at']) ? (int) $state['expires_at'] : 0;
        $stopped = (int) $state['stopped_at'];
        $ended = $stopped && $expires ? min($expires, $stopped) : ($expires ?: $stopped);
        if (!$stopped && empty($state['enabled']) && $expires) {
            $ended = min($expires, time());
        }
        if (Olama_Performance_Monitor_Logger::is_currently_enabled()) $ended = time();
        $duration = ($started && $ended) ? max(0, $ended - $started) : 0;
        $capture_id = $cpu_ready ? $state['capture_id'] : '';
        $captured = $started ? $this->session_log_count($started, $ended, $capture_id) : $total_logs;

        echo '<section class="olama-perf-panel olama-perf-session"><h2>Diagnostic Session Summary</h2>';
        echo '<div class="olama-perf-session-grid">';
        echo '<span><strong>Start time</strong>' . esc_html($started ? wp_date('Y-m-d H:i:s', $started) : 'Not started') . '</span>';
        echo '<span><strong>End time</strong>' . esc_html($ended ? wp_date('Y-m-d H:i:s', $ended) : 'Not scheduled') . '</span>';
        echo '<span><strong>Duration</strong>' . esc_html($duration ? human_time_diff($started, $ended) : 'Not available') . '</span>';
        echo '<span><strong>Retained session requests</strong>' . esc_html(number_format_i18n($captured)) . '</span>';
        echo '</div></section>';
    }

    private function render_capture_cpu($analyzer, $state, $ready) {
        echo '<section class="olama-perf-panel"><h2>PHP CPU by Capture</h2>';
        if (!$ready) {
            echo '<p>CPU reporting is unavailable because the performance log database could not be upgraded.</p></section>';
            return;
        }

        $options = array();
        if ($state['capture_id']) {
            $options[$state['capture_id']] = wp_date('Y-m-d H:i:s', (int) $state['started_at']) . ' (latest)';
        }
        foreach ($analyzer->capture_options() as $capture) {
            if (!isset($options[$capture['capture_id']])) {
                $options[$capture['capture_id']] = $capture['first_request'];
            }
        }
        if (!$options) {
            echo '<p>Start a diagnostic capture to collect CPU data. Earlier logs have no CPU measurements.</p></section>';
            return;
        }

        $selected = isset($_GET['cpu_capture']) && is_string($_GET['cpu_capture']) ? sanitize_key(wp_unslash($_GET['cpu_capture'])) : '';
        $capture_id = isset($options[$selected]) ? $selected : array_key_first($options);
        $page = isset($_GET['page']) && 'olama-tools' === $_GET['page'] ? 'olama-tools' : 'olama-performance-monitor';
        echo '<form method="get" action="' . esc_url(admin_url('admin.php')) . '">';
        echo '<input type="hidden" name="tab" value="dashboard"><input type="hidden" name="page" value="' . esc_attr($page) . '">';
        echo '<label for="olama-perf-cpu-capture">Capture</label> <select id="olama-perf-cpu-capture" name="cpu_capture">';
        foreach ($options as $id => $label) {
            echo '<option value="' . esc_attr($id) . '"' . selected($capture_id, $id, false) . '>' . esc_html($label) . '</option>';
        }
        echo '</select> <button type="submit" class="button">Show capture</button></form>';

        $cpu = $analyzer->capture_cpu($capture_id);
        if (empty($cpu['measured'])) {
            echo '<p>' . esc_html(empty($cpu['requests']) ? 'No requests have been retained for this capture yet.' : 'PHP CPU measurements are unavailable for this capture.') . '</p></section>';
            return;
        }

        printf(
            '<p><strong>%s PHP CPU</strong> across %s of %s retained requests.</p>',
            esc_html($this->ms((float) $cpu['total_cpu_us'] / 1000)),
            esc_html(number_format_i18n($cpu['measured'])),
            esc_html(number_format_i18n($cpu['requests']))
        );
        echo '<p>CPU totals include shared PHP work during each request and are grouped by its callback owner. MySQL runs in a separate process. Requests without a single known owner are listed as Unattributed.</p>';
        $this->render_cpu_table('Top plugins and request owners', $cpu['owners'], false);
        $this->render_cpu_table('Top actions and routes', $cpu['actions'], true);
        echo '</section>';
    }

    private function render_cpu_table($title, $rows, $include_action) {
        echo '<h3>' . esc_html($title) . '</h3>';
        echo '<div class="olama-perf-table-wrap"><table class="widefat striped"><thead><tr><th>Request owner</th>';
        if ($include_action) {
            echo '<th>Action or route</th>';
        }
        echo '<th>Requests</th><th>Total PHP CPU</th><th>Average PHP CPU</th><th>Queries</th></tr></thead><tbody>';
        foreach ($rows as $row) {
            echo '<tr><td>' . esc_html($row['request_owner'] ?: 'Unattributed') . '</td>';
            if ($include_action) {
                echo '<td><code>' . esc_html($row['request_action'] ?: 'Unknown request') . '</code></td>';
            }
            echo '<td>' . esc_html(number_format_i18n($row['requests'])) . '</td>';
            echo '<td>' . esc_html($this->ms((float) $row['total_cpu_us'] / 1000)) . '</td>';
            echo '<td>' . esc_html($this->ms((float) $row['avg_cpu_us'] / 1000)) . '</td>';
            echo '<td>' . esc_html(number_format_i18n($row['queries'])) . '</td></tr>';
        }
        echo '</tbody></table></div>';
    }

    private function render_log_table($title, $rows) {
        echo '<details class="olama-perf-panel olama-perf-collapsible"><summary><span>' . esc_html($title) . '</span><strong>' . esc_html(number_format_i18n(count($rows))) . '</strong></summary>';
        if (!$rows) {
            echo '<p>No matching logs yet.</p></details>';
            return;
        }
        echo '<div class="olama-perf-table-wrap"><table class="widefat striped olama-perf-log-table"><thead><tr><th>Severity</th><th>Time</th><th>Module</th><th>Request Label</th><th class="num">Elapsed</th><th class="num">Memory</th><th>Details</th></tr></thead><tbody>';
        foreach ($rows as $row) {
            echo '<tr>';
            echo '<td>' . $this->severity_badges(isset($row['severity_badges']) ? $row['severity_badges'] : array()) . '</td>';
            echo '<td>' . esc_html($row['created_at']) . '</td>';
            echo '<td>' . esc_html($row['module']) . '</td>';
            echo '<td><code>' . esc_html($this->request_label($row)) . '</code></td>';
            echo '<td class="num">' . esc_html($this->ms($row['elapsed_ms'])) . '</td>';
            echo '<td class="num">' . esc_html($this->mb($row['peak_mb'])) . '</td>';
            echo '<td><details class="olama-perf-row-details"><summary class="button button-small">Details</summary>' . $this->request_details($row) . '</details></td>';
            echo '</tr>';
        }
        echo '</tbody></table></div></details>';
    }

    private function render_group_table($title, $rows, $columns) {
        echo '<details class="olama-perf-panel olama-perf-collapsible"><summary><span>' . esc_html($title) . '</span><strong>' . esc_html(number_format_i18n(count($rows))) . '</strong></summary>';
        if (!$rows) {
            echo '<p>No matching data yet.</p></details>';
            return;
        }
        echo '<table class="widefat striped"><thead><tr>';
        foreach ($columns as $column) {
            echo '<th>' . esc_html(ucwords(str_replace('_', ' ', $column))) . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($rows as $row) {
            echo '<tr>';
            foreach ($columns as $column) {
                $value = isset($row[$column]) ? $row[$column] : '';
                if (false !== strpos($column, 'duration')) {
                    $value = $this->ms($value);
                } elseif (false !== strpos($column, 'memory')) {
                    $value = $this->mb($value);
                }
                echo '<td>' . ('action_name' === $column ? '<code>' . esc_html($value) . '</code>' : esc_html($value)) . '</td>';
            }
            echo '</tr>';
        }
        echo '</tbody></table></details>';
    }

    private function render_critical_events($critical) {
        echo '<details class="olama-perf-panel olama-perf-collapsible"><summary><span>Critical durations, memory warnings and frequent actions</span><strong>' . esc_html(number_format_i18n(count($critical['events']) + count($critical['repeated']))) . '</strong></summary>';
        if (empty($critical['events']) && empty($critical['repeated'])) {
            echo '<p>No matching events yet.</p></details>';
            return;
        }
        if (!empty($critical['events'])) {
            $this->render_log_table('Duration / Memory Warnings', $critical['events']);
        }
        if (!empty($critical['repeated'])) {
            $this->render_group_table('Repeated AJAX Over 30 Times', $critical['repeated'], array('action_name', 'module', 'repeats', 'elapsed_ms', 'peak_mb'));
        }
        echo '</details>';
    }

    private function render_recommendations($recommendations) {
        echo '<section class="olama-perf-panel"><h2>Recommendations</h2>';
        if (!$recommendations) {
            echo '<p>No rule-based recommendations yet.</p></section>';
            return;
        }
        echo '<div class="olama-perf-rec-grid">';
        foreach ($recommendations as $recommendation) {
            echo '<article class="olama-perf-rec is-' . esc_attr($recommendation['severity']) . '">';
            echo '<div><span class="olama-perf-badge badge-' . esc_attr($recommendation['severity']) . '">' . esc_html(ucfirst($recommendation['severity'])) . '</span> <span class="olama-perf-confidence">Confidence: ' . esc_html($recommendation['confidence']) . '</span></div>';
            echo '<h3>' . esc_html($recommendation['affected_module']) . '</h3>';
            echo '<p><strong>Pattern:</strong> <code>' . esc_html($recommendation['detected_pattern']) . '</code></p>';
            echo '<p><strong>Evidence:</strong> ' . esc_html($recommendation['evidence']) . '</p>';
            echo '<p><strong>Suggested fix:</strong> ' . esc_html($recommendation['suggested_fix']) . '</p>';
            echo '</article>';
        }
        echo '</div></section>';
    }

    private function render_unknown_table($rows, $wrapped) {
        if (!$wrapped) {
            echo '<section class="olama-perf-panel"><h2>Unclassified / New Module Candidates</h2>';
        }
        if (!$rows) {
            echo '<p>No unknown module candidates yet.</p>';
            if (!$wrapped) {
                echo '</section>';
            }
            return;
        }

        echo '<table class="widefat striped"><thead><tr><th>Suggested Module</th><th>Confidence</th><th>Reason</th><th>Action</th><th>Page Slug</th><th>Plugin Folder</th><th>Count</th><th>Max Duration</th><th>Max Memory</th><th>Action</th></tr></thead><tbody>';
        foreach ($rows as $row) {
            $suggested = $row['suggested_module'] ? $row['suggested_module'] : $row['inferred_action_prefix'];
            if (!$suggested && !$row['inferred_action_prefix'] && !$row['inferred_page_slug'] && !$row['inferred_plugin_slug']) {
                continue;
            }
            echo '<tr><td>' . esc_html($suggested) . '</td><td>' . esc_html(isset($row['confidence']) ? $row['confidence'] : 'low') . '</td><td>' . esc_html(isset($row['reason']) ? $row['reason'] : '') . '</td><td><code>' . esc_html($row['action_name']) . '</code></td><td>' . esc_html($row['inferred_page_slug']) . '</td><td>' . esc_html($row['inferred_plugin_slug']) . '</td><td>' . esc_html($row['count']) . '</td><td>' . esc_html($this->ms($row['max_duration'])) . '</td><td>' . esc_html($this->mb($row['max_memory'])) . '</td><td>';
            $match_value = $row['inferred_action_prefix'] ? $row['inferred_action_prefix'] . '_' : ($row['inferred_page_slug'] ? $row['inferred_page_slug'] : $row['inferred_plugin_slug']);
            $match_type  = $row['inferred_action_prefix'] ? 'action_prefix' : ($row['inferred_page_slug'] ? 'page_slug' : 'plugin_slug');
            if ($suggested && $match_value) {
                $this->post_button('Create module rule', 'create_rule_from_candidate', array('module_name' => $this->title_from_slug($suggested), 'match_type' => $match_type, 'match_value' => $match_value), 'button button-small');
            } else {
                echo '<span aria-hidden="true">&mdash;</span><span class="screen-reader-text">No module rule suggestion available.</span>';
            }
            echo '</td></tr>';
        }
        echo '</tbody></table>';
        if (!$wrapped) {
            echo '</section>';
        }
    }

    private function rule_form($rule) {
        $rule = wp_parse_args($rule, array('id' => 0, 'module_name' => '', 'match_type' => 'action_prefix', 'match_value' => '', 'priority' => 10, 'is_enabled' => 1));
        echo '<form method="post" class="olama-perf-rule-form">';
        wp_nonce_field('olama_perf_action');
        echo '<input type="hidden" name="olama_perf_action" value="save_rule">';
        echo '<input type="hidden" name="rule_id" value="' . esc_attr($rule['id']) . '">';
        echo '<label>Module Name<input type="text" name="module_name" value="' . esc_attr($rule['module_name']) . '" required></label>';
        echo '<label>Match Type<select name="match_type">';
        foreach ($this->classifier->valid_match_types() as $type) {
            echo '<option value="' . esc_attr($type) . '" ' . selected($rule['match_type'], $type, false) . '>' . esc_html($type) . '</option>';
        }
        echo '</select></label>';
        echo '<label>Match Value<input type="text" name="match_value" value="' . esc_attr($rule['match_value']) . '" required></label>';
        echo '<label>Priority<input type="number" name="priority" value="' . esc_attr($rule['priority']) . '" min="1"></label>';
        echo '<label class="olama-perf-check"><input type="checkbox" name="is_enabled" value="1" ' . checked($rule['is_enabled'], 1, false) . '> Enabled</label>';
        submit_button($rule['id'] ? 'Update Rule' : 'Add Rule', 'primary', 'submit', false);
        echo '</form>';
    }

    private function save_rule() {
        global $wpdb;
        $rule_id     = isset($_POST['rule_id']) ? absint($_POST['rule_id']) : 0;
        $match_type  = isset($_POST['match_type']) ? sanitize_key(wp_unslash($_POST['match_type'])) : '';
        $module_name = isset($_POST['module_name']) ? sanitize_text_field(wp_unslash($_POST['module_name'])) : '';
        $match_value = isset($_POST['match_value']) ? sanitize_text_field(wp_unslash($_POST['match_value'])) : '';

        if (!in_array($match_type, $this->classifier->valid_match_types(), true) || '' === $module_name || '' === $match_value) {
            return false;
        }

        $data = array(
            'module_name' => $module_name,
            'match_type'  => $match_type,
            'match_value' => $match_value,
            'priority'    => isset($_POST['priority']) ? max(1, absint($_POST['priority'])) : 10,
            'is_enabled'  => isset($_POST['is_enabled']) ? 1 : 0,
            'updated_at'  => current_time('mysql'),
        );

        if ($rule_id) {
            $wpdb->update($wpdb->prefix . 'olama_performance_module_rules', $data, array('id' => $rule_id));
            return false;
        } else {
            $data['created_at'] = current_time('mysql');
            $wpdb->insert($wpdb->prefix . 'olama_performance_module_rules', $data);
            return true;
        }
    }

    private function create_rule_from_candidate() {
        $_POST['rule_id']    = 0;
        $_POST['priority']   = 10;
        $_POST['is_enabled'] = 1;
        $this->save_rule();
    }

    private function delete_rule() {
        global $wpdb;
        $wpdb->delete($wpdb->prefix . 'olama_performance_module_rules', array('id' => isset($_POST['rule_id']) ? absint($_POST['rule_id']) : 0), array('%d'));
    }

    private function toggle_rule() {
        global $wpdb;
        $id = isset($_POST['rule_id']) ? absint($_POST['rule_id']) : 0;
        $current = $wpdb->get_var($wpdb->prepare("SELECT is_enabled FROM {$wpdb->prefix}olama_performance_module_rules WHERE id = %d", $id));
        $wpdb->update($wpdb->prefix . 'olama_performance_module_rules', array('is_enabled' => $current ? 0 : 1, 'updated_at' => current_time('mysql')), array('id' => $id));
    }

    private function test_rule() {
        global $wpdb;
        $id = isset($_POST['rule_id']) ? absint($_POST['rule_id']) : 0;
        $rule = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}olama_performance_module_rules WHERE id = %d", $id), ARRAY_A);
        return $rule ? $this->recent_rule_matches($rule) : 0;
    }

    private function save_settings() {
        update_option(
            OLAMA_PERF_OPTION_SETTINGS,
            array(
                'slow_threshold_ms'    => isset($_POST['slow_threshold_ms']) ? max(1, absint($_POST['slow_threshold_ms'])) : 1000,
                'memory_warning_mb'    => isset($_POST['memory_warning_mb']) ? max(1, absint($_POST['memory_warning_mb'])) : 128,
                'critical_duration_ms' => isset($_POST['critical_duration_ms']) ? max(1, absint($_POST['critical_duration_ms'])) : 10000,
                'retention_limit'      => isset($_POST['retention_limit']) ? max(100, absint($_POST['retention_limit'])) : 5000,
            ),
            false
        );
    }

    private function save_baseline_snapshot() {
        $analyzer = new Olama_Performance_Monitor_Analyzer($this->dashboard_filters());
        $summary  = $analyzer->snapshot_summary();

        update_option(
            'olama_perf_baseline_snapshot',
            array(
                'created_at' => current_time('mysql'),
                'name'       => 'Baseline ' . current_time('mysql'),
                'summary'    => $summary,
            ),
            false
        );
    }

    private function clear_logs() {
        global $wpdb;
        $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}olama_performance_logs");
    }

    private function reclassify_existing_logs() {
        global $wpdb;

        $table    = $wpdb->prefix . 'olama_performance_logs';
        $last_id  = 0;
        $updated  = 0;
        $batch    = 200;

        do {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT id, action_name, uri, referer, request_type, module, inferred_action_prefix, inferred_page_slug, inferred_plugin_slug, suggested_module
                    FROM {$table}
                    WHERE id > %d
                    ORDER BY id ASC
                    LIMIT %d",
                    $last_id,
                    $batch
                ),
                ARRAY_A
            );

            foreach ($rows as $row) {
                $last_id = (int) $row['id'];
                $metadata = $this->classifier->classify(
                    $row['action_name'],
                    $row['uri'],
                    $row['referer'],
                    $row['request_type'],
                    $row['inferred_page_slug'],
                    $row['inferred_plugin_slug']
                );

                $new_data = array(
                    'module'                 => $metadata['module'],
                    'inferred_action_prefix' => $metadata['inferred_action_prefix'],
                    'inferred_page_slug'     => $metadata['inferred_page_slug'],
                    'inferred_plugin_slug'   => $metadata['inferred_plugin_slug'],
                    'suggested_module'       => $metadata['suggested_module'],
                );

                $changed = false;
                foreach ($new_data as $key => $value) {
                    if ((string) $row[$key] !== (string) $value) {
                        $changed = true;
                        break;
                    }
                }

                if ($changed) {
                    $wpdb->update(
                        $table,
                        $new_data,
                        array('id' => (int) $row['id']),
                        array('%s', '%s', '%s', '%s', '%s'),
                        array('%d')
                    );
                    $updated++;
                }
            }
        } while (count($rows) === $batch);

        return $updated;
    }

    private function recent_rule_matches($rule) {
        global $wpdb;
        $logs = $wpdb->get_results("SELECT action_name, uri, referer, inferred_page_slug, inferred_plugin_slug FROM {$wpdb->prefix}olama_performance_logs ORDER BY id DESC LIMIT 500", ARRAY_A);
        $count = 0;
        foreach ($logs as $log) {
            if ($this->classifier->test_rule_against_log($rule, $log)) {
                $count++;
            }
        }
        return $count;
    }

    private function session_log_count($started, $ended, $capture_id) {
        global $wpdb;

        if ($capture_id) {
            return (int) $wpdb->get_var($wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->prefix}olama_performance_logs WHERE capture_id = %s",
                $capture_id
            ));
        }
        $start = wp_date('Y-m-d H:i:s', (int) $started);
        if ($ended) {
            return (int) $wpdb->get_var(
                $wpdb->prepare(
                    "SELECT COUNT(*) FROM {$wpdb->prefix}olama_performance_logs WHERE created_at >= %s AND created_at <= %s",
                    $start,
                    wp_date('Y-m-d H:i:s', (int) $ended)
                )
            );
        }

        return (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->prefix}olama_performance_logs WHERE created_at >= %s",
                $start
            )
        );
    }

    private function dashboard_filters() {
        return array(
            'module'       => isset($_GET['module']) ? sanitize_text_field(wp_unslash($_GET['module'])) : '',
            'request_type' => isset($_GET['request_type']) ? sanitize_key(wp_unslash($_GET['request_type'])) : '',
            'severity'     => isset($_GET['severity']) ? sanitize_key(wp_unslash($_GET['severity'])) : '',
            'search'       => isset($_GET['search']) ? sanitize_text_field(wp_unslash($_GET['search'])) : '',
            'min_duration' => isset($_GET['min_duration']) ? max(0, (float) $_GET['min_duration']) : 0,
            'min_memory'   => isset($_GET['min_memory']) ? max(0, (float) $_GET['min_memory']) : 0,
            'time_range'   => isset($_GET['time_range']) ? sanitize_key(wp_unslash($_GET['time_range'])) : 'all',
        );
    }

    private function select_field($label, $name, $current, $options) {
        echo '<label>' . esc_html($label) . '<select name="' . esc_attr($name) . '">';
        foreach ($options as $value => $text) {
            echo '<option value="' . esc_attr($value) . '" ' . selected($current, $value, false) . '>' . esc_html($text) . '</option>';
        }
        echo '</select></label>';
    }

    private function post_button($label, $action, $fields = array(), $class = 'button') {
        echo '<form method="post" class="olama-perf-inline-form">';
        wp_nonce_field('olama_perf_action');
        echo '<input type="hidden" name="olama_perf_action" value="' . esc_attr($action) . '">';
        foreach ($fields as $key => $value) {
            echo '<input type="hidden" name="' . esc_attr($key) . '" value="' . esc_attr($value) . '">';
        }
        echo '<button type="submit" class="' . esc_attr($class) . '">' . esc_html($label) . '</button></form>';
    }

    private function number_field($label, $name, $value) {
        echo '<label>' . esc_html($label) . '<input type="number" name="' . esc_attr($name) . '" value="' . esc_attr($value) . '" min="1"></label>';
    }

    private function severity_badges($badges) {
        if (!$badges) {
            return '<span class="olama-perf-badge badge-info">Unknown</span>';
        }

        $html = '';
        foreach ($badges as $badge) {
            $class = strtolower(str_replace(' ', '-', $badge));
            $html .= '<span class="olama-perf-badge badge-' . esc_attr($class) . '">' . esc_html($badge) . '</span> ';
        }

        return $html;
    }

    private function request_details($row) {
        $fields = array(
            'Timestamp'              => 'created_at',
            'Module'                 => 'module',
            'Action/request label'   => 'request_label',
            'Request type'           => 'request_type',
            'Method'                 => 'method',
            'Elapsed ms'             => 'elapsed_ms',
            'PHP CPU'                => 'php_cpu_us',
            'Request owner'          => 'request_owner',
            'CPU action or route'    => 'request_action',
            'Peak memory'            => 'peak_mb',
            'Query count'            => 'query_count',
            'Status'                 => 'http_status',
            'Masked IP'              => 'masked_ip',
            'URI'                    => 'uri',
            'Referrer'               => 'referer',
            'User agent'             => 'user_agent',
            'Inferred action prefix' => 'inferred_action_prefix',
            'Inferred page slug'     => 'inferred_page_slug',
            'Inferred plugin slug'   => 'inferred_plugin_slug',
            'Suggested module'       => 'suggested_module',
        );

        $html = '<dl class="olama-perf-details">';
        foreach ($fields as $label => $key) {
            $value = isset($row[$key]) ? $row[$key] : '';
            if ('request_label' === $key) {
                $value = $this->request_label($row);
            }
            if ('elapsed_ms' === $key) {
                $value = $this->ms($value);
            }
            if ('php_cpu_us' === $key) {
                $value = isset($row[$key]) ? $this->ms((float) $row[$key] / 1000) : 'Unavailable';
            }
            if ('peak_mb' === $key) {
                $value = $this->mb($value);
            }
            $html .= '<dt>' . esc_html($label) . '</dt><dd>' . esc_html((string) $value) . '</dd>';
        }
        $html .= '</dl>';

        return $html;
    }

    private function render_notice() {
        if (empty($_GET['olama_perf_message'])) {
            return;
        }
        $message = sanitize_key(wp_unslash($_GET['olama_perf_message']));
        $labels = array(
            'monitor_started' => 'Monitoring started.',
            'monitor_stopped' => 'Monitoring stopped.',
            'logs_cleared'    => 'Logs cleared.',
            'cache_cleared'   => 'Detection cache cleared.',
            'clear_start_15'  => 'Logs and detection cache cleared. A 15-minute diagnostic is now running.',
            'baseline_saved'  => 'Current summary saved as baseline.',
            'settings_saved'  => 'Settings saved.',
            'rule_saved'      => 'Module rule saved.',
            'rule_created'    => 'Rule created. You may reclassify existing logs to update older entries.',
            'rule_deleted'    => 'Module rule deleted.',
            'rule_updated'    => 'Module rule updated.',
            'rule_tested'     => 'Rule tested against recent logs.',
            'logs_reclassified' => 'Existing logs reclassified.',
        );
        if (in_array($message,['monitor_started','clear_start_15'],true) && !Olama_Performance_Monitor_Logger::is_currently_enabled()) return;
        if ('monitor_stopped' === $message && Olama_Performance_Monitor_Logger::is_currently_enabled()) return;
        if (isset($labels[$message])) {
            $notice = $labels[$message];
            if ('logs_reclassified' === $message && isset($_GET['updated'])) {
                $notice .= ' Rows updated: ' . number_format_i18n(absint($_GET['updated'])) . '.';
            }
            if ('rule_tested' === $message && isset($_GET['matches'])) {
                $notice .= ' Recent matches: ' . number_format_i18n(absint($_GET['matches'])) . '.';
            }
            echo '<div class="notice notice-success is-dismissible"><p>' . esc_html($notice) . '</p></div>';
        }
    }

    private function redirect_with_message($message, $tab = '', $extra_args = array()) {
        $args = array('page' => 'olama-performance-monitor', 'olama_perf_message' => $message);
        if ($tab) {
            $args['tab'] = $tab;
        }
        foreach ($extra_args as $key => $value) {
            $args[sanitize_key($key)] = sanitize_text_field((string) $value);
        }
        wp_safe_redirect(add_query_arg($args, admin_url('admin.php')));
        exit;
    }

    private function time_remaining($state) {
        if (empty($state['enabled'])) {
            return 'Not running';
        }
        $remaining = max(0, (int) $state['expires_at'] - time());
        return floor($remaining / 60) . 'm ' . ($remaining % 60) . 's';
    }

    private function ms($value) {
        return number_format_i18n((float) $value, 2) . 'ms';
    }

    private function mb($value) {
        return number_format_i18n((float) $value, 2) . 'MB';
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

    private function title_from_slug($slug) {
        return ucwords(str_replace(array('-', '_'), ' ', (string) $slug));
    }
}
