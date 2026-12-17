<?php
defined('ABSPATH') || exit;

require_once __DIR__.'/login-summary.php';
class Olama_Overview {
    public static function boot() {
        add_action('wp_ajax_olama_ops_live',function () {
            self::authorize();
            self::live(($_GET['view'] ?? '') === 'exams');
            wp_die();
        });
        add_action('admin_post_olama_advisory',['Olama_Advisory','run']);
        add_action('admin_post_olama_inspect',['Olama_Report','download']);
        add_action('admin_post_olama_ops_report',function () {
            self::authorize();
            nocache_headers();
            header('Content-Type: application/json');
            header('Content-Disposition: attachment; filename=olama-incidents.json');
            echo wp_json_encode(['incidents'=>get_option('olama_ops_incidents',[]),
                'trends'=>get_option('olama_ops_trends',[]),'cloudflare'=>Olama_Cloudflare::data(),'timeline'=>get_option('olama_ops_history',[]),'changes'=>get_option('olama_ops_changes',[])],JSON_PRETTY_PRINT);
            exit;
        });
    }

    private static function authorize() {
        if (!current_user_can('olama_access_tools')) wp_die('Forbidden','',['response'=>403]);
        check_ajax_referer('olama_ops');
    }

    public static function form($action) {
        echo '<form method="post">';
        wp_nonce_field('olama_perf_action');
        echo '<input type="hidden" name="olama_perf_action" value="'.esc_attr($action).'">';
    }

    public static function settings() {
        if (!current_user_can('manage_options')) return;
        echo '<section class="olama-perf-panel"><h2>Background monitoring</h2>';
        self::form('ops');
        echo '<div class="opm-toggles">';
        foreach ([
            'record'=>['Background recording','Keep exam requests, login and XML-RPC traffic, 404s, server errors and a sample of other traffic between captures.'],
            'mail'=>['Incident emails','Email the administrator about critical failures, persistent high-priority issues and recoveries.'],
        ] as $key=>[$name,$description]) {
            echo '<label class="opm-toggle"><span><strong>'.esc_html($name).'</strong>'.esc_html($description).'</span>';
            echo '<input type="checkbox" role="switch" name="'.$key.'" '.checked(1,get_option('olama_ops_'.$key),false).'><i aria-hidden="true"></i></label>';
        }
        echo '</div>';
        echo '<p><label><input type="checkbox" name="daily" '.checked(1,get_option('olama_ops_daily'),false).'> Email daily review to the WordPress administrator</label> · <label>Review time <input type="time" name="digest_hour" value="'.esc_attr(get_option('olama_ops_hour','18:00')).'"> '.esc_html(wp_timezone_string()).'</label></p>';
        Olama_Diagnostics::fields();
        echo '<div class="opm-save"><button class="button button-primary">Save monitoring preferences</button></div></form></section>';
        $jobs=Olama_Operations::deferred();
        $until=get_option('olama_ops_protect',0);
        echo '<section class="olama-perf-panel"><h2>Exam protection</h2>';
        echo '<p>'.esc_html($jobs ? 'Eligible scheduled hooks · '.implode(', ',$jobs) : 'No scheduled jobs are eligible for deferral. Use the olama_ops_deferrable_hooks filter to approve nonessential jobs.').'</p>';
        if ($jobs || $until>time()) {
            self::form('protect');
            echo '<button class="button" name="enable" value="'.($until>time()?0:1).'">'.esc_html($until>time()?'Resume jobs now · automatic restart '.wp_date('H:i',$until):'Defer eligible jobs for one hour').'</button></form>';
        }
        echo '</section>';
    }

    public static function render($tab) {
        $nonce=wp_create_nonce('olama_ops');
        echo '<div class="opm">';
        if ($tab==='overview') Olama_Login_Summary::render();
        if ($tab==='incidents') {
            echo '<p><a class="button" href="'.esc_url(admin_url('admin-post.php?action=olama_ops_report&_ajax_nonce='.$nonce)).'">Download incident history · JSON</a></p>';
            $list=get_option('olama_ops_incidents',[]);
            if (!$list) echo '<p>No incidents recorded. Detection runs on WP-Cron during monitoring.</p>';
            foreach ($list as $i) {
                echo '<section><h2>'.esc_html(wp_date('M j, H:i',$i['start']).' – '.($i['end']?wp_date('M j, H:i',$i['end']):'Recovery unconfirmed')).'</h2>';
                echo '<p>'.esc_html(implode(' · ',array_unique(array_merge($i['first']['reasons'] ?? [],$i['last']['reasons'])))).'</p>';
                if (!empty($i['signals'])) {
                    $signals=$i['signals'];
                    $save=$signals['slow'] ?? $signals['extreme'] ?? null;
                    $near=[];
                    foreach (['probe'=>'possible scanning','missing'=>'404 burst','rpc'=>'XML-RPC traffic','login'=>'login traffic','sql_delay'=>'SQL delays','burst'=>'request burst'] as $k=>$label) {
                        if ($save && isset($signals[$k]) && abs($signals[$k]['first']-$save['first'])<=30) $near[]=$label;
                    }
                    if ($near) echo '<p><strong>Within 30 seconds of exam delays</strong> · '.esc_html(implode(', ',$near)).'. Timing alone cannot establish cause.</p>';
                }
                self::table(['Activity','Rows','PHP CPU ms','Mean ms','Queries / request'],$i['last']['top']);
                if (!empty($i['signals'])) {
                    $signals=[];
                    foreach ($i['signals'] as $key=>$hit) $signals[]=[$key,wp_date('H:i:s',$hit['first']),$hit['count'],$hit['seconds'],$hit['source'] ?? null];
                    self::table(['Signal','First crossing','Count','Window s','Source'],$signals);
                }
                if (!empty($i['context'])) {
                    echo '<details><summary>Second-by-second context · retained observations within 60 s of onset</summary>';
                    $rows=$i['context'];
                    foreach ($rows as &$second) $second['t']=wp_date('H:i:s',$second['t']);
                    unset($second);
                    self::table(['Time','Rows','404','Probes','Auth paths','Saves','Worst save ms','Queries','PHP CPU ms','Max SQL ms'],$rows);
                    echo '</details>';
                }
                echo '<details><summary>Evidence and preceding windows</summary><pre>'.esc_html(wp_json_encode($i,JSON_PRETTY_PRINT)).'</pre></details></section>';
            }
            global $wpdb;
            echo '<section><h2>Exam history by full capture</h2><p>Retained operations only. Compare sessions with similar attempt counts. Partial captures can understate totals.</p>';
            if ((int)get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION)===Olama_Performance_Monitor_Activator::SCHEMA_VERSION) {
                $rows=$wpdb->get_results("SELECT MIN(created_at) first_seen,exam_id,COUNT(DISTINCT attempt_key) attempts,
                    SUM(action_name='olama_exam_autosave') saves,
                    ROUND(AVG(IF(action_name='olama_exam_autosave',elapsed_ms,NULL))) save_ms,
                    ROUND(AVG(IF(action_name='olama_exam_autosave',query_count,NULL))) queries,
                    SUM(write_result!='ok') failures FROM {$wpdb->prefix}olama_performance_logs
                    WHERE capture_id IS NOT NULL AND exam_id IS NOT NULL GROUP BY capture_id,exam_id
                    ORDER BY first_seen DESC LIMIT 40",ARRAY_A);
                $version=get_option('olama_ops_versions',[]);
                $updates=get_option('olama_ops_changes',[]);
                foreach ($rows as &$capture) {
                    $stamp=(new DateTimeImmutable($capture['first_seen'],wp_timezone()))->getTimestamp();
                    foreach (['olama-exam-engine','olama-performance-monitor'] as $slug) {
                        $current=null;
                        foreach ($version as $path=>$v) if (dirname($path)===$slug) $current=$v;
                        foreach ($updates as [$changed,$plugin,$old,$new]) {
                            if ($changed>$stamp && $plugin===$slug && $new!=='Manual marker') $current=$old;
                        }
                        $capture[$slug]=$current;
                    }
                }
                unset($capture);
                self::table(['First write','Exam ID','Attempts','Save calls','Mean save ms','Queries / save','Errors','Estimated engine','Estimated monitor'],$rows);
                echo '<p>Version estimates use retained change history at the first recorded write. A capture can span an upgrade.</p>';
            }
            echo '</section><section><h2>Olama version changes</h2>';
            $changes=get_option('olama_ops_changes',[]);
            foreach ($changes as &$change) $change[0]=wp_date('M j, H:i',$change[0]);
            self::table(['First observed','Plugin','Previous','Current'],$changes);
            echo '</section></div>';
            return;
        }
        wp_enqueue_script('olama-live',OLAMA_PERF_URL.'assets/live.js',[],OLAMA_PERF_VERSION,true);
        $url=admin_url('admin-ajax.php?action=olama_ops_live&view='.$tab.'&_ajax_nonce='.$nonce);
        echo '<div class="opm-tools"><label>Refresh <select id="opm-rate"><option value="0">Manual</option><option value="15">15 seconds</option><option value="30" selected>30 seconds</option><option value="60">60 seconds</option></select></label> <button class="button" id="opm-refresh">Refresh now</button> <span role="status" id="opm-status"></span></div>';
        if ($tab==='overview') Olama_Briefing::download_form();
        echo '<div id="opm-live" data-url="'.esc_url($url).'">';
        self::live($tab==='exams');
        echo '</div></div>';
    }

    public static function table($labels,$rows) {
        if (!$rows) {
            echo '<p>No observations in this window.</p>';
            return;
        }
        echo '<div class="opm-scroll"><table><thead><tr>';
        foreach ($labels as $label) echo '<th>'.esc_html($label).'</th>';
        echo '</tr></thead><tbody>';
        foreach ($rows as $row) {
            echo '<tr>';
            foreach ($row as $v) echo '<td>'.esc_html($v ?? '—').'</td>';
            echo '</tr>';
        }
        echo '</tbody></table></div>';
    }

    private static function live($exams) {
        global $wpdb;
        $now=time();
        $state=Olama_Performance_Monitor_Logger::get_state();
        $running=Olama_Performance_Monitor_Logger::is_currently_enabled();
        if ((int)get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION)!==Olama_Performance_Monitor_Activator::SCHEMA_VERSION) {
            echo '<p>Monitor tables unavailable. Check database migration permissions.</p>';
            return;
        }
        $r=Olama_Operations::snapshot($now-299,$now+1);
        if (!$r) {
            echo '<p>Cannot read monitoring data.</p>';
            return;
        }
        $assessment=Olama_Briefing::review($r);
        if ($exams) Olama_Briefing::headline($assessment,true);
        else {
            Olama_Briefing::overview($assessment);
            echo '<details class="ob-technical"><summary>Technical measurements and capture controls</summary>';
        }
        echo '<section class="opm-bar"><div><strong>'.esc_html($running?'Full capture until '.wp_date('H:i:s',$state['expires_at']):'Full capture off').'</strong>';
        echo '<div>Background recording '.(get_option('olama_ops_record')?'on':'off').' · Updated '.esc_html(wp_date('H:i:s T')).'</div></div>';
        self::form($running?'stop':'start');
        if (!$running) echo '<select aria-label="Capture duration" name="minutes"><option value="5">5 minutes</option><option value="15" selected>15 minutes</option><option value="30">30 minutes</option></select> ';
        echo '<button class="button button-primary">'.($running?'Stop capture':'Start capture').'</button></form></section>';
        $h=$r['host'];
        $issues=$r['reasons'];
        $headline=$issues?implode(' · ',$issues):($r['n']?'No thresholds crossed in retained data':'No recent request data');
        echo '<section class="opm-signal '.($issues?'attention':'').'"><h2>'.esc_html($headline).'</h2>';
        echo 'Last five minutes · '.(int)$r['n'].' retained requests'.($r['sampled']?' · Includes sampled traffic':'').' · Missing measurements show —';
        if ($r['failed']) echo '<p>Check the affected exam attempts before asking students to retry. Operation errors may include duplicate submissions.</p>';
        if ($r['missing']>=20) echo '<p>Review missing URLs alongside exam delays. HTTP 404 responses alone do not establish a cause.</p>';
        echo '</section>';
        if ($exams) {
            Olama_Insights::exams($r);
            echo '<section><h2>Exam writes · last five minutes</h2>';
            self::table(['Exam ID','Attempts','Saves','Submissions','Errors','Prior save round trip (ms)','Offline events','Image errors'],$r['exams']);
            echo '<p>Attempts count distinct attempts with a write result. Browser events arrive with the next write. Requires the updated exam engine.</p></section>';
            $rows=$wpdb->get_results($wpdb->prepare("SELECT exam_id,action_name,write_result,COUNT(*) n FROM {$wpdb->prefix}olama_performance_logs WHERE observed_at >= %d AND write_result IS NOT NULL AND write_result!='ok' GROUP BY exam_id,action_name,write_result ORDER BY n DESC LIMIT 20",$now-299),ARRAY_A);
            echo '<section><h2>Unsuccessful operations</h2>';
            self::table(['Exam','Action','Reason','Count'],$rows);
            echo '</section>';
        } else {
            echo '<div class="opm-metrics">';
            foreach (['Host CPU'=>[$h['cpu'] ?? null,'%'],'Host RAM'=>[$h['ram'] ?? null,'%'],
                'PHP busy / pool'=>[isset($h['workers'],$h['total'])?$h['workers'].' / '.$h['total']:null,''],
                'Mean response'=>[$r['latency'],' ms'],'Mean SQL time'=>[$r['db'],' ms'],'Exam attempts'=>[$r['n']?$r['attempts']:null,'']] as $label=>[$value,$unit]) {
                echo '<section>'.esc_html($label).'<b>'.esc_html($value===null?'—':$value.$unit).'</b></section>';
            }
            echo '</div><section><h2>Workload by measured PHP CPU</h2>';
            self::table(['Activity','Rows','PHP CPU ms','Mean ms','Queries / request'],$r['top']);
            echo '<p>Includes shared WordPress work. SQL timing requires existing query timing instrumentation. PHP CPU excludes database CPU.</p></section>';
            $start=microtime(true);
            $ping=$wpdb->get_var('SELECT 1');
            $ms=round((microtime(true)-$start)*1000,1);
            $jobs=[];
            foreach (_get_cron_array() as $time=>$group) {
                if ($time>$now+900) break;
                foreach (array_keys($group) as $job) {
                    if ($job!==Olama_Operations::JOB) $jobs[]=wp_date('H:i',$time).' · '.$job;
                }
            }
            $last=get_option('olama_ops_cursor',0);
            echo '<section><h2>Exam readiness</h2>';
            self::table(['Check','Observation'],[
                ['Host collector',$h?'Updated '.wp_date('H:i:s',$h['time']):'Missing or stale'],
                ['Disk used',isset($h['disk'])?$h['disk'].'%':null],
                ['PHP queue',$h['queue'] ?? null],
                ['Database round trip',$ping?$ms.' ms':'Failed'],
                ['Persistent object cache',wp_using_ext_object_cache()?'Active':'Inactive'],
                ['Incident recorder',!$running && !get_option('olama_ops_record')?'Idle':($last?($now-$last>150?'Delayed · ':'Last check · ').wp_date('H:i:s',$last):'Waiting for WP-Cron')],
                ['Logger preparation · excludes insert',isset($r['overhead'])?$r['overhead'].' ms':null],
                ['Scheduled or overdue · next 15 min',implode(', ',array_slice($jobs,0,8)) ?: 'None']
            ]);
            echo '<h3>MySQL server status</h3>';
            self::table(['Counter','Current value'],$r['mysql'] ?: []);
            echo '</section>';
        }
        $history=get_option('olama_ops_history',[]);
        echo '<section><h2>Recent monitoring windows</h2>';
        echo '<p>Save times cover retained requests. Lock counters cover the entire database server. Missing measurements appear as —.</p>';
        $recent=end($history);
        $baseline=[];
        foreach ($history as $v) {
            if ($v['time']<$recent['time'] && !$v['reasons'] && $v['save_ms']>0 && $v['attempts']>0 && abs(($v['time']-$v['from'])-60)<=10 && abs($recent['attempts']-$v['attempts'])<=max(2,$recent['attempts']*0.3)) {
                $baseline[]=$v['save_ms'];
            }
        }
        if (count($baseline)>=3 && $recent['save_ms']>0 && abs(($recent['time']-$recent['from'])-60)<=10) {
            sort($baseline);
            $median=$baseline[(int)floor(count($baseline)/2)];
            echo '<p>'.esc_html('Last recorded window · autosave average '.$recent['save_ms'].' ms · '.sprintf('%+.0f%%',100*($recent['save_ms']/$median-1)).' against a typical '.$median.' ms in recent quiet windows.').'</p>';
        }
        $rows=[];
        foreach (array_reverse(array_slice($history,-12)) as $v) {
            $rows[]=[wp_date('H:i:s',$v['time']),$v['n'],$v['attempts'],$v['save_count'] ?? null,$v['save_ms'],$v['save_p95'] ?? null,$v['save_p99'] ?? null,$v['save_queries'],$v['failed'],$v['deadlocks'] ?? null,$v['lock_waits'] ?? null,$v['lock_ms'] ?? null,$v['host']['cpu'] ?? null,$v['host']['ram'] ?? null];
        }
        self::table(['End','Rows','Attempts','Saves','Mean save ms','P95 ms','P99 ms','Queries / save','Write errors','DB deadlocks','DB waits','DB wait ms','CPU %','RAM %'],$rows);
        echo '</section>';
        if (!$exams) echo '</details>';
    }
}
