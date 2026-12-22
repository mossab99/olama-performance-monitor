<?php
defined('ABSPATH') || exit;

class Olama_Operations {
    const OPTIONS = ['record','pressure','history','incidents','mail','protect','versions','changes','last_mail','cursor','limits','trends','alerts','notifications','hour','daily','digest_date','days','seen','enabled_since','mail_schema','policy','pause','runtime','regular','transitions'];
    const JOB = 'olama_ops_tick';

    public static function boot() {
        add_filter('cron_schedules', function ($s) {
            $s['olama_minute'] = ['interval'=>60, 'display'=>'Olama monitoring minute'];
            return $s;
        });
        add_action('init', static function() {
            if (wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) self::setup();
            else Olama_Recorder::ensure();
        });
        add_action('admin_init', [__CLASS__, 'install']);
        add_action('olama_ops_urgent',[__CLASS__,'tick']);
        add_action(self::JOB, [__CLASS__, 'tick']);
        add_action(self::JOB, ['Olama_Alerts','daily'],20);
        add_action(self::JOB, ['Olama_Notifications','clean'],30);
        add_filter('pre_get_ready_cron_jobs', [__CLASS__, 'protect']);
        register_deactivation_hook(OLAMA_PERF_FILE, [__CLASS__, 'disable']);
    }

    public static function setup() {
        if (!get_option('olama_ops_mail_schema') || (int)get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION)!==Olama_Performance_Monitor_Activator::SCHEMA_VERSION) {
            Olama_Lock::run('install',static function() {
                if (Olama_Performance_Monitor_Activator::maybe_upgrade()) Olama_Notifications::install();
            });
        }
        Olama_Recorder::ensure(true);
    }

    public static function install() {
        if (wp_doing_ajax() || !current_user_can('olama_access_tools')) return;
        if (!in_array($_GET['page'] ?? '', ['olama-tools','olama-performance-monitor'],true) && wp_next_scheduled(self::JOB)
            && (int)get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION)===Olama_Performance_Monitor_Activator::SCHEMA_VERSION) return;
        self::setup();
        $versions = [];
        foreach (get_option('active_plugins', []) as $plugin) {
            if (strpos($plugin, 'olama-') !== 0 || !is_file(WP_PLUGIN_DIR.'/'.$plugin)) continue;
            $versions[$plugin] = get_file_data(WP_PLUGIN_DIR.'/'.$plugin, ['version'=>'Version'])['version'];
        }
        $old = get_option('olama_ops_versions', []);
        if ($old != $versions) {
            $changes = get_option('olama_ops_changes', []);
            foreach (array_unique(array_merge(array_keys($old),array_keys($versions))) as $key) {
                if ($old && ($old[$key] ?? '') !== ($versions[$key] ?? '')) {
                    array_unshift($changes, [time(),dirname($key),$old[$key] ?? 'inactive',$versions[$key] ?? 'inactive']);
                }
            }
            update_option('olama_ops_changes',array_slice($changes,0,30),false);
            update_option('olama_ops_versions',$versions,false);
        }
    }

    public static function disable() {
        wp_unschedule_hook(self::JOB);
        foreach (['olama_security_notify','olama_security_heartbeat','olama_security_quick_scan','olama_security_continue_scan'] as $hook) {
            wp_unschedule_hook($hook);
        }
        wp_clear_scheduled_hook('olama_ops_urgent');
        delete_option('olama_ops_protect');
    }

    public static function deferred() {
        // Only site-approved, nonessential jobs may be delayed.
        return array_diff((array) apply_filters('olama_ops_deferrable_hooks', []), [self::JOB,'olama_ops_urgent']);
    }

    public static function protect($pre) {
        if ($pre !== null || get_option('olama_ops_protect',0) <= time()) return $pre;
        $defer = self::deferred();
        if (!$defer) return null;
        $ready = [];
        foreach (_get_cron_array() as $stamp=>$jobs) {
            if ($stamp > microtime(true)) break;
            $jobs = array_diff_key($jobs,array_flip($defer));
            if ($jobs) $ready[$stamp] = $jobs;
        }
        return $ready;
    }

    public static function host_path() {
        if (defined('OLAMA_METRICS_FILE')) return OLAMA_METRICS_FILE;
        $domain=preg_replace('/^www[.]/i','',(string)wp_parse_url(home_url(),PHP_URL_HOST));
        return '/var/lib/olama/'.sanitize_file_name($domain).'/host.json';
    }

    public static function host() {
        $path=self::host_path();
        if (!@is_readable($path)) return [];
        $data = json_decode((string) @file_get_contents($path,false,null,0,1048576),true);
        if (!is_array($data) || abs(time()-(int)($data['time'] ?? 0)) > 90) return [];
        $out = [];
        foreach (['time','cpu','ram','disk','workers','total','queue','steal','iowait','swap','swap_in','swap_out','load'] as $key) {
            if (isset($data[$key]) && is_numeric($data[$key])) $out[$key] = (float)$data[$key];
        }
        $out['peak_cpu']=$out['cpu'] ?? null;
        $out['peak_ram']=$out['ram'] ?? null;
        $out['peak_queue']=$out['queue'] ?? null;
        $since=$last=null;
        $limit=Olama_Diagnostics::limits()['cpu'];
        foreach ((array)($data['history'] ?? []) as $point) {
            if (abs(time()-(int)($point['time'] ?? 0))>60) continue;
            $stamp=(int)$point['time'];
            if (($point['cpu'] ?? -1)>=$limit) {
                if (!$since || $stamp-$last>6) $since=$stamp;
                if ($stamp-$since>=15) $out['cpu_pressure']=1;
                $last=$stamp;
            } else $since=null;
            foreach (['cpu','ram','queue'] as $metric) {
                if (is_numeric($point[$metric] ?? null)) {
                    $out['peak_'.$metric]=max($out['peak_'.$metric],(float)$point[$metric]);
                }
            }
        }
        return $out;
    }

    public static function snapshot($from,$to) {
        global $wpdb;
        $table = $wpdb->prefix.'olama_performance_logs';
        $where = $wpdb->prepare('observed_at >= %d AND observed_at < %d',$from,$to);
        $row = $wpdb->get_row("SELECT COUNT(*) n, ROUND(AVG(elapsed_ms)) latency,
            MAX(elapsed_ms) worst, MAX(peak_mb) peak, ROUND(AVG(db_ms),1) db,
            ROUND(AVG(logger_ms),2) overhead, SUM(http_status=404) missing,
            SUM(http_status>=500) errors, SUM(write_result IS NOT NULL AND write_result!='ok') failed,
            SUM(write_result IN ('save_failed','submit_failed','db_error')) write_errors,
            SUM(write_result='ok') confirmed,
            SUM(action_name IN ('olama_exam_autosave','olama_exam_submit')) exam_calls,
            SUM(action_name IN ('olama_exam_autosave','olama_exam_submit') AND write_result IS NULL) unknown_writes,
            SUM(capture_id IS NULL) sampled, COUNT(DISTINCT attempt_key) attempts,
            COUNT(IF(action_name='olama_exam_autosave',elapsed_ms,NULL)) save_count,
            ROUND(AVG(IF(action_name='olama_exam_autosave',elapsed_ms,NULL))) save_ms,
            ROUND(AVG(IF(action_name='olama_exam_autosave',query_count,NULL))) save_queries
            FROM $table WHERE $where",ARRAY_A);
        if (!$row) return [];
        // Nearest rank. Fetch only two values even in a large capture.
        $count=(int)$row['save_count'];
        if ($count) {
            foreach ([50,95,99] as $pct) {
                $offset=(int)ceil($count*$pct/100)-1;
                $row['save_p'.$pct]=$wpdb->get_var("SELECT elapsed_ms FROM $table WHERE $where
                    AND action_name='olama_exam_autosave' AND elapsed_ms IS NOT NULL
                    ORDER BY elapsed_ms LIMIT $offset,1");
            }
        }
        $row['from']=$from;
        $row['time']=$to;
        $row['host']=self::host();
        $previous=$wpdb->suppress_errors(true);
        $row['mysql']=$wpdb->get_results("SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running','Innodb_row_lock_current_waits','Innodb_deadlocks','Innodb_row_lock_waits','Innodb_row_lock_time','Uptime')",ARRAY_A);
        $wpdb->suppress_errors($previous);
        $row['top']=$wpdb->get_results("SELECT COALESCE(NULLIF(action_name,''),request_type) activity,
            COUNT(*) n, ROUND(SUM(php_cpu_us)/1000,1) cpu_ms, ROUND(AVG(elapsed_ms)) latency,
            ROUND(AVG(query_count)) queries FROM $table WHERE $where
            GROUP BY activity ORDER BY cpu_ms DESC,n DESC LIMIT 8",ARRAY_A);
        $row['exams']=$wpdb->get_results("SELECT exam_id,COUNT(DISTINCT attempt_key) attempts,
            SUM(action_name='olama_exam_autosave' AND write_result='ok') saves,
            SUM(action_name='olama_exam_submit' AND write_result='ok') submissions,
            SUM(write_result!='ok') failed, ROUND(AVG(NULLIF(previous_save_ms,0))) browser_ms,
            SUM(disconnects) offline,SUM(image_errors) images
            FROM $table WHERE $where AND exam_id IS NOT NULL GROUP BY exam_id
            ORDER BY failed DESC, attempts DESC LIMIT 25",ARRAY_A);
        $row['signals']=Olama_Diagnostics::detect($from,$to);
        $row['reasons']=self::reasons($row);
        return $row;
    }

    public static function reasons($r) {
        $h=$r['host'];
        $settings=Olama_Performance_Monitor_Logger::get_settings();
        $issues=[];
        if (!empty($h['cpu_pressure'])) $issues[]='Elevated host CPU across 15 seconds';
        if (($h['peak_ram'] ?? 0)>=Olama_Diagnostics::limits()['ram']) $issues[]='High host memory usage';
        $names=['burst'=>'Request burst','missing'=>'HTTP 404 burst','probe'=>'Possible automated scan',
            'login'=>'Repeated logins','rpc'=>'Repeated XML-RPC','slow'=>'Slow autosaves','extreme'=>'Extreme exam latency',
            'sql_delay'=>'High SQL duration','failed'=>'Failed writes'];
        foreach ($r['signals'] as $type=>$hit) $issues[]=$names[$type].' · '.$hit['count'].' in '.$hit['seconds'].'s';
        if ((isset($r['signals']['slow']) || isset($r['signals']['extreme'])) && array_intersect_key($r['signals'],array_flip(['missing','probe','burst','login','rpc','sql_delay']))) {
            $issues[]='Exam delays and other signals in this interval. Review timing before attributing cause.';
        }
        if (($h['peak_queue'] ?? 0)>0) $issues[]='PHP requests queued';
        foreach (($r['mysql'] ?? []) as $stat) {
            if (strtolower($stat['Variable_name'])==='innodb_row_lock_current_waits' && (int)$stat['Value']>0) {
                $issues[]='InnoDB row lock waits observed';
            }
        }
        if ($r['failed']) $issues[]=$r['failed'].' unsuccessful exam operations';
        if ($r['errors']) $issues[]=$r['errors'].' HTTP server errors';
        if ($r['worst'] >= $settings['critical_duration_ms']) $issues[]='Critical request duration';
        if ($r['peak'] >= $settings['memory_warning_mb']) $issues[]='PHP memory threshold reached';
        if ($r['n']>=5 && $r['latency'] >= $settings['slow_threshold_ms']) $issues[]='High average response time';
        return $issues;
    }

    public static function tick() {
        Olama_Recorder::run([__CLASS__,'collect']);
    }

    public static function collect($now,$urgent) {
        if ((int)get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION)!==Olama_Performance_Monitor_Activator::SCHEMA_VERSION) {
            throw new Olama_Recorder_Error('Recorder schema unavailable');
        }
        $cursor=(int)Olama_Lock::read('cursor',$now-60);
        $from=max($now-600,$cursor);
        if ($from >= $now) {
            if (!$urgent && $from===$now) update_option('olama_ops_regular',$now,false);
            return;
        }
        $records=get_option('olama_ops_incidents',[]);
        $open=$records && empty($records[0]['end']);
        $state=Olama_Performance_Monitor_Logger::get_state();
        $last_end=$state['stopped_at'] ?: $state['expires_at'];
        if (!$open && !get_option('olama_ops_record') && !Olama_Performance_Monitor_Logger::is_currently_enabled() && $last_end<$from) {
            // No new samples while idle. Retention is enforced after collection.
            return;
        }
        $r=self::snapshot($from,$now);
        if (!$r || !Olama_Lock::owns('tick')) throw new Olama_Recorder_Error('Snapshot unavailable');
        if (!$r['n'] && !get_option('olama_ops_record') && !Olama_Performance_Monitor_Logger::is_currently_enabled() && !$open) {
            update_option('olama_ops_cursor',$now,false);
            return;
        }
        $history=get_option('olama_ops_history',[]);
        $prev=end($history);
        if ($prev && $prev['time']==$from) {
            $a=array_column($prev['mysql'] ?? [],'Value','Variable_name');
            $b=array_column($r['mysql'] ?? [],'Value','Variable_name');
            if (isset($a['Uptime'],$b['Uptime']) && $b['Uptime'] >= $a['Uptime']) {
                foreach (['Innodb_deadlocks'=>'deadlocks','Innodb_row_lock_waits'=>'lock_waits','Innodb_row_lock_time'=>'lock_ms'] as $counter=>$key) {
                    if (isset($a[$counter],$b[$counter]) && $b[$counter] >= $a[$counter]) {
                        $r[$key]=(int)$b[$counter]-(int)$a[$counter];
                    }
                }
                if (!empty($r['deadlocks'])) $r['reasons'][]='Database server recorded InnoDB deadlocks';
            }
        }
        // Capture may have just restarted after an intentional idle interval.
        $since=(int)get_option('olama_ops_enabled_since',0);
        $regular=(int)get_option('olama_ops_regular',$cursor);
        $gap=$now-max($regular,$since,(int)$state['started_at']);
        Olama_Alerts::check($r,$gap,$urgent);
        if (!Olama_Lock::owns('tick')) throw new Olama_Recorder_Error('Recorder disconnected');
        Olama_Insights::archive($r);
        $event='';
        if ($open && isset($records[0]['anchor']) && empty($records[0]['context_done'])) {
            $anchor=$records[0]['anchor'];
            $timeline=array_column($records[0]['context'] ?? [],null,'t');
            $timeline=array_replace($timeline,array_column(Olama_Diagnostics::context($anchor),null,'t'));
            ksort($timeline);
            $records[0]['context']=array_values($timeline);
            $records[0]['context_done']=$now>$anchor+60;
        }
        if ($r['reasons']) {
            update_option('olama_ops_pressure',$now+120,true);
            if (!$open) {
                $event='Detected';
                $anchor=$r['signals']?min(array_column($r['signals'],'first')):$from;
                array_unshift($records,['anchor'=>$anchor,'context'=>Olama_Diagnostics::context($anchor),'start'=>$anchor,'end'=>null,'before'=>array_slice($history,-10),
                    'versions'=>get_option('olama_ops_versions',[]),'first'=>$r]);
            }
            foreach ($r['signals'] as $key=>$hit) {
                $old=$records[0]['signals'][$key] ?? null;
                if (!$old || $old['count']<$hit['count']) {
                    $hit['first']=$old['first'] ?? $hit['first'];
                    $records[0]['signals'][$key]=$hit;
                }
            }
            $records[0]['last']=$r;
            $records[0]['quiet']=0;
            unset($records[0]['healthy_since']);
        } elseif ($open && !$urgent) {
            // This evidence envelope is separate from individual signal lifecycles.
            $last=$records[0]['last'];
            $observed=$r['n'] && (!$last['host'] || $r['host']) && (!$last['failed'] || $r['confirmed'])
                && (empty($last['host']['peak_queue']) || isset($r['host']['queue']))
                && (empty($last['db']) || $r['db']!==null);
            if (!$observed || $gap>Olama_Recorder::LATE) unset($records[0]['healthy_since']);
            if ($observed) $records[0]['healthy_since']=$records[0]['healthy_since'] ?? $now;
            if (isset($records[0]['healthy_since']) && $now-$records[0]['healthy_since']>=600) {
                $records[0]['end']=$now;
                $records[0]['after']=$r;
                $event='Recovered';
            }
        }
        if ($open || $event) update_option('olama_ops_incidents',array_slice($records,0,20),false);
        Olama_Performance_Monitor_Logger::enforce_retention();
        $history[]=$r;
        if (!Olama_Lock::owns('tick')) throw new Olama_Recorder_Error('Lost ownership before history write');
        if (!update_option('olama_ops_history',array_slice($history,-60),false)) throw new Olama_Recorder_Error('History write failed');
        if (!update_option('olama_ops_cursor',$now,false)) throw new Olama_Recorder_Error('Cursor write failed');
        if (!$urgent && !update_option('olama_ops_regular',$now,false)) throw new Olama_Recorder_Error('Regular timestamp write failed');
    }
}
