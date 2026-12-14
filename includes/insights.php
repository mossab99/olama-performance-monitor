<?php
defined('ABSPATH') || exit;

final class Olama_Insights {
    public static function archive($r) {
        // Keep quarter-hour totals separate from the detailed incident ring.
        $points=get_option('olama_ops_trends',[]);
        $k=(int)(floor(($r['time']-1)/900)*900);
        $p=$points[$k] ?? ['start'=>$r['from'],'n'=>0,'saves'=>0,'errors'=>0,'sampled'=>0,
            'duration'=>0,'save_duration'=>0,'seconds'=>0,'peak_cpu'=>null,'peak_ram'=>null];
        $p['end']=$r['time'];
        $p['seconds']+=$r['time']-$r['from'];
        $p['n']+=(int)$r['n'];
        $p['sampled']+=(int)$r['sampled'];
        $p['errors']+=(int)$r['failed'];
        $p['saves']+=(int)$r['save_count'];
        $p['duration']+=$r['n']*$r['latency'];
        $p['save_duration']+=$r['save_count']*$r['save_ms'];
        foreach (['peak_cpu','peak_ram'] as $key) {
            if (isset($r['host'][$key])) $p[$key]=max($p[$key],$r['host'][$key]);
        }
        $points[$k]=$p;
        update_option('olama_ops_trends',array_slice($points,-1344,null,true),false);
    }

    public static function chart($title,$points) {
        $values=array_filter($points,'is_numeric');
        if (!$values) return;
        $max=max(1,max($values));
        echo '<h3>'.esc_html($title).'</h3><div class="opm-bars">';
        foreach ($points as $t=>$value) {
            $label=wp_date('M j H:i:s',$t).' · '.($value ?? '—');
            echo '<span title="'.esc_attr($label).'" style="height:'.($value===null?0:max(1,round(100*$value/$max))).'%"></span>';
        }
        echo '</div><small>'.esc_html(wp_date('M j H:i:s',array_key_first($points)).' – '.wp_date('M j H:i:s',array_key_last($points)).' · Peak '.max($values)).'</small>';
    }

    public static function render($tab) {
        if ((int)get_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION)!==Olama_Performance_Monitor_Activator::SCHEMA_VERSION) {
            echo '<p>Log migration pending.</p>';
            return;
        }
        $hours=(int)($_GET['hours'] ?? 1);
        if (!in_array($hours,[1,6,24,72],true)) $hours=1;
        echo '<div class="opm"><section><div class="opm-tools">Window ';
        foreach ([1,6,24,72] as $n) {
            echo '<a class="button '.($hours===$n?'button-primary':'').'" href="'.esc_url(add_query_arg('hours',$n)).'">'.$n.' h</a> ';
        }
        echo '</div>';
        if ($tab==='cloudflare') Olama_Cloudflare::render($hours);
        else self::$tab($hours);
        echo '</section></div>';
    }

    private static function health($hours) {
        global $wpdb;
        $host=Olama_Operations::host();
        echo '<h2>Server health</h2>';
        if (!$host) echo '<p>No fresh host snapshot. Install the private VPS collector and check PHP read permissions.</p>';
        else {
            echo '<p>Last sample · '.esc_html(wp_date('M j H:i:s',(int)$host['time'])).'</p>';
            $rows=[];
            foreach (['cpu'=>'CPU %','steal'=>'Steal %','iowait'=>'I/O wait %','load'=>'1 min load','ram'=>'RAM %','swap'=>'Swap %',
                'swap_in'=>'Swap in B / sample second','swap_out'=>'Swap out B / sample second','disk'=>'Disk used %',
                'workers'=>'Active PHP workers','total'=>'Pool size','queue'=>'PHP queue'] as $key=>$label) $rows[]=[$label,$host[$key] ?? null];
            Olama_Overview::table(['Host metric','Latest'],$rows);
        }
        $history=get_option('olama_ops_history',[]);
        $last=end($history);
        echo '<h3>MySQL · last recorder check</h3>';
        Olama_Overview::table(['Server counter','Reading'],$last['mysql'] ?? []);
        $cpu=$ram=$latency=[];
        $since=time()-3600*$hours;
        $points=$hours===1?$history:get_option('olama_ops_trends',[]);
        foreach ($points as $r) {
            $t=$r['time'] ?? $r['end'];
            if ($t<$since) continue;
            $cpu[$t]=$r['host']['peak_cpu'] ?? $r['peak_cpu'] ?? null;
            $ram[$t]=$r['host']['peak_ram'] ?? $r['peak_ram'] ?? null;
            $latency[$t]=$r['latency'] ?? (isset($r['duration']) && $r['n']?round($r['duration']/$r['n']):null);
        }
        echo '<p>Recorded intervals only. Longer views use quarter-hour summaries. Hover over bars for times.</p>';
        self::chart('Peak CPU %',$cpu);
        self::chart('Peak RAM %',$ram);
        self::chart('Mean WordPress ms',$latency);
        $where=$wpdb->prepare('observed_at >= %d AND logger_ms IS NOT NULL',$since);
        $table=$wpdb->prefix.'olama_performance_logs';
        $n=(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE $where");
        if ($n) {
            $offset=(int)floor(($n-1)/2);
            $ms=$wpdb->get_var("SELECT logger_ms FROM $table WHERE $where ORDER BY logger_ms LIMIT $offset,1");
            echo '<p>Logger P50 before insert · '.esc_html($ms).' ms · excludes startup, query instrumentation and log insert.</p>';
        }
    }

    private static function traffic($hours) {
        global $wpdb;
        $table=$wpdb->prefix.'olama_performance_logs';
        $since=time()-3600*$hours;
        echo '<h2>Traffic intelligence</h2><p>Retained rows only. Background mode favors exam, login, XML-RPC and error traffic. Probe labels flag patterns, not verified attacks. Sources are pseudonymous. Country requires a trusted proxy.</p>';
        foreach (['Category'=>"COALESCE(category,'Legacy')",'Source'=>'source_key','Endpoint'=>'LEFT(uri,150)','Country'=>'country'] as $label=>$expr) {
            $rows=$wpdb->get_results($wpdb->prepare("SELECT $expr item, COUNT(*) requests,SUM(http_status=404) missing,
                SUM(category='Login') logins,SUM(category='XML-RPC') rpc,SUM(category='Probe') probes,
                ROUND(SUM(php_cpu_us)/1000,1) cpu,ROUND(AVG(elapsed_ms)) latency
                FROM $table WHERE observed_at >= %d GROUP BY item ORDER BY requests DESC LIMIT 15",$since),ARRAY_A);
            Olama_Overview::table([$label,'Rows','404','Login','XML-RPC','Probes','PHP CPU ms','Mean ms'],$rows);
        }
    }

    private static function database($hours) {
        global $wpdb,$wp_object_cache;
        $since=time()-3600*$hours;
        $table=$wpdb->prefix.'olama_performance_logs';
        $external=wp_using_ext_object_cache();
        echo '<h2>Database and object cache</h2><p>External object cache · '.esc_html($external?'Enabled · '.get_class($wp_object_cache):'Off').' · Redis connection · ';
        $redis='Unverified';
        if ($external && is_callable([$wp_object_cache,'redis_status'])) {
            try { $redis=$wp_object_cache->redis_status()?'Connected':'Disconnected'; } catch (Throwable $e) {}
        }
        echo esc_html($redis).'</p>';
        $rows=$wpdb->get_results($wpdb->prepare("SELECT COALESCE(NULLIF(action_name,''),request_type) activity,COUNT(*) timed,
            ROUND(AVG(query_count)) queries,ROUND(AVG(elapsed_ms),1) elapsed,ROUND(AVG(db_ms),1) db,
            ROUND(AVG(elapsed_ms-db_ms),1) remaining,ROUND(AVG(php_cpu_us)/1000,1) cpu
            FROM $table WHERE observed_at >= %d AND db_ms IS NOT NULL GROUP BY activity ORDER BY timed DESC LIMIT 20",$since),ARRAY_A);
        Olama_Overview::table(['Activity','Timed rows','Queries','Elapsed ms','SQL ms','Non-SQL ms','PHP CPU ms'],$rows);
        $counts=$owners=[];
        $profiles=$wpdb->get_col($wpdb->prepare("SELECT profile FROM $table WHERE observed_at >= %d AND profile IS NOT NULL ORDER BY observed_at DESC LIMIT 2000",$since));
        foreach ($profiles as $json) {
            $p=json_decode($json,true);
            foreach (['cache_hits','cache_misses','slow','duplicates','truncated'] as $k) {
                if (isset($p[$k])) $counts[$k]=($counts[$k] ?? 0)+$p[$k];
            }
            if (isset($p['max_ms'])) $counts['slowest_ms']=max($counts['slowest_ms'] ?? 0,$p['max_ms']);
            foreach ($p['owners'] ?? [] as $key=>$n) $owners[$key]=($owners[$key] ?? 0)+$n;
        }
        echo '<p>Latest '.count($profiles).' profiles. SQL sampling is configurable under Settings. Query details cover at most 2,000 queries per request. Duplicate counts use identical statements. Only aggregate counters are stored.</p>';
        foreach (['Profile totals'=>$counts,'Slow queries by calling plugin'=>$owners] as $title=>$data) {
            $rows=[];
            foreach ($data as $name=>$n) $rows[]=[$name,$n];
            Olama_Overview::table([$title,'Value'],$rows);
        }
    }

    public static function exams($r) {
        global $wpdb;
        $table=$wpdb->prefix.'olama_performance_logs';
        $where=$wpdb->prepare("observed_at BETWEEN %d AND %d AND action_name IN ('olama_exam_autosave','olama_exam_submit')",$r['from'],$r['time']-1);
        $rows=$wpdb->get_results("SELECT action_name,COUNT(*) requests,SUM(write_result='ok') ok,
            SUM(write_result!='ok') failed,SUM(write_result IS NULL) unconfirmed,
            ROUND(100*SUM(IF(write_result='ok',1,0))/COUNT(*),1) pct FROM $table WHERE $where GROUP BY action_name",ARRAY_A);
        echo '<section><h2>Exam health · last five minutes</h2><p>'.(int)$r['attempts'].' active writers · Autosave P50 / P95 / P99 ms · '.esc_html(implode(' / ',[$r['save_p50'] ?? '—',$r['save_p95'] ?? '—',$r['save_p99'] ?? '—'])).'</p>';
        if (class_exists('Olama_Exam_Engine')) {
            $attempts=$wpdb->prefix.'olama_exam_attempts';
            if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($attempts)))===$attempts) {
                $open=$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $attempts WHERE submitted_at IS NULL AND is_preview=0 AND started_at >= %s",gmdate('Y-m-d H:i:s',current_time('timestamp')-DAY_IN_SECONDS)));
                echo '<p>Open attempts started in the past day · '.esc_html($open ?? '—').' (includes idle students and abandoned attempts)</p>';
            }
        }
        Olama_Overview::table(['Operation','Requests','Confirmed','Failed','Unconfirmed','Confirmed % of calls'],$rows);
        $points=[];
        for ($t=$r['from'];$t<$r['time'];$t+=60) $points[$t]=0;
        $start=(int)$r['from'];
        foreach ($wpdb->get_results("SELECT FLOOR((observed_at-$start)/60) bucket,COUNT(*) n FROM $table WHERE $where AND action_name='olama_exam_autosave' GROUP BY bucket") as $row) $points[$start+60*$row->bucket]=(int)$row->n;
        self::chart('Recorded autosaves per minute',$points);
        echo '</section>';
    }

    private static function compare($hours) {
        echo '<h2>Compare equal windows around a change</h2><p>Only complete recorded intervals inside each window count. Compare coverage, sample mix and volume before interpreting differences. New changes need time to collect an after window.</p>';
        if (current_user_can('manage_options')) {
            Olama_Overview::form('mark');
            echo '<input required maxlength="100" name="label" placeholder="Change made now" aria-label="Change made now"> <button class="button">Mark change now</button></form>';
        }
        $points=get_option('olama_ops_trends',[]);
        $changes=get_option('olama_ops_changes',[]);
        $edge=Olama_Cloudflare::data()['rows'] ?? [];
        if (!$changes) echo '<p>No changes recorded yet.</p>';
        foreach ($changes as [$time,$label,$old,$new]) {
            echo '<h3>'.esc_html(wp_date('M j H:i',$time).' · '.$label.' '.$old.' → '.$new).'</h3>';
            $rows=[];
            foreach (['Before'=>$time-$hours*3600,'After'=>$time] as $side=>$from) {
                $to=$from+$hours*3600;
                $group=array_filter($points,static function($p) use ($from,$to){return $p['start']>=$from && $p['end']<=$to;});
                $sum=static function($k) use ($group){return array_sum(array_column($group,$k));};
                $n=$sum('n');
                $s=$sum('saves');
                $cf=array_filter($edge,static function($p) use ($from,$to){return $p['time']-900>=$from && $p['time']<=$to;});
                $rows[]=[$side,round($sum('seconds')/60,1),$n,$sum('sampled'),$n?round($sum('duration')/$n):null,$s,
                    $s?round($sum('save_duration')/$s):null,$sum('errors'),count($cf)*15,$cf?array_sum(array_column($cf,'requests')):null,$cf?array_sum(array_column($cf,'origin')):null];
            }
            Olama_Overview::table(['Period','Minutes','Rows','Background','Mean ms','Saves','Mean save ms','Write failures','Edge min','Zone requests','Origin responses'],$rows);
        }
    }
}
