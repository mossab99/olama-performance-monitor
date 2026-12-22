<?php
defined('ABSPATH') || exit;

final class Olama_Report {
    const PERIODS=['15m'=>'Last 15 minutes','1h'=>'Last hour','today'=>'Today','yesterday'=>'Yesterday','24h'=>'Last 24 hours','7d'=>'Last 7 days','custom'=>'Custom dates'];

    public static function range($args,$now) {
        $day=$now->setTime(0,0);
        $end=$now->getTimestamp();
        $period=$args['period'] ?? '24h';
        if ($period==='today') return [$day->getTimestamp(),$end];
        if ($period==='yesterday') return [$day->modify('-1 day')->getTimestamp(),$day->getTimestamp()];
        if ($period==='custom') {
            $dates=[];
            foreach (['from','to'] as $key) {
                $v=$args[$key] ?? '';
                if (!is_string($v) || !preg_match('/^\d{4}-\d{2}-\d{2}$/D',$v)) return [];
                $date=DateTimeImmutable::createFromFormat('!Y-m-d',$v,$now->getTimezone());
                if (!$date || $date->format('Y-m-d')!==$v) return [];
                $dates[]=$date;
            }
            if ($dates[0]->diff($dates[1])->days>=31) return [];
            $start=$dates[0]->getTimestamp();
            $stop=min($end,$dates[1]->modify('+1 day')->getTimestamp());
            return $start<$stop && $stop-$start<=32*DAY_IN_SECONDS?[$start,$stop]:[];
        }
        $duration=['15m'=>900,'1h'=>3600,'24h'=>86400,'7d'=>604800][$period] ?? 0;
        return $duration?[$end-$duration,$end]:[];
    }

    public static function download() {
        if (!current_user_can('olama_access_tools')) wp_die('Forbidden','',['response'=>403]);
        check_admin_referer('olama_inspect');
        $range=self::range($_GET,current_datetime());
        if (!$range || $range[0]>=$range[1]) wp_die('Choose a valid period of up to 31 days ending today or earlier.');
        $report=self::build(...$range);
        $json=wp_json_encode($report,JSON_PRETTY_PRINT|JSON_INVALID_UTF8_SUBSTITUTE);
        if (!$json) wp_die('Could not generate report.');
        nocache_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename=olama-system-report-'.wp_date('Y-m-d-His').'.json');
        echo $json;
        exit;
    }

    private static function totals($points,$from,$to) {
        $n=$saves=$duration=$errors=$elapsed=$seconds=$background=0;
        foreach ($points as $p) {
            if ($p['start']<$from || $p['end']>$to) continue;
            $n+=$p['n'];
            $saves+=$p['saves'];
            $background+=$p['sampled'];
            $duration+=$p['save_duration'];
            $elapsed+=$p['duration'];
            $seconds+=$p['seconds'];
            $errors+=$p['errors'];
        }
        return ['requests'=>$n,'background'=>$background,'saves'=>$saves,'unsuccessful'=>$errors,
            'mean_ms'=>$n?round($elapsed/$n):null,'save_ms'=>$saves?round($duration/$saves):null,
            'coverage_minutes'=>round($seconds/60,1),'coverage_percent'=>min(100,round(100*$seconds/max(1,$to-$from),1))];
    }

    public static function summary($from,$to) {
        $points=get_option('olama_ops_trends',[]);
        $a=self::totals($points,$from,$to);
        $b=self::totals($points,$from-($to-$from),$from);
        $change=null;
        $text='Too little comparable coverage to judge the trend.';
        if ($a['coverage_percent']>=75 && $b['coverage_percent']>=75 && min($a['requests'],$b['requests'])>=20 && $b['mean_ms']>0) {
            $mix=abs($a['background']/$a['requests']-$b['background']/$b['requests']);
            $ratio=$a['requests']/$b['requests'];
            if ($mix<=0.2 && $ratio>=0.5 && $ratio<=2) {
                $change=round(100*($a['mean_ms']/$b['mean_ms']-1),1);
                $text=abs($change)<5?'Mean response time is stable compared with the previous equal period.':
                    'Mean response time was '.abs($change).'% '.($change>0?'slower':'faster').' than the previous equal period.';
            } else $text='Traffic volume or recording mix changed too much for a reliable comparison.';
        }
        $critical=$recovered=$warnings=0;
        foreach (get_option('olama_ops_notifications',[]) as $event) {
            if ($event['time']<$from || $event['time']>=$to) continue;
            if ($event['type']==='Recovered') $recovered++;
            if (!in_array($event['type'],['Opened','Escalated'],true)) continue;
            if (($event['severity'] ?? '')==='Critical') $critical++;
            else $warnings++;
        }
        return $a+compact('critical','recovered','warnings')+['previous'=>$b,'change_percent'=>$change,'interpretation'=>$text];
    }

    // Only allow known counters. Never include raw paths, user identifiers, change labels or SQL text.
    private static function window($r) {
        $out=array_intersect_key($r,array_flip(['from','time','n','latency','worst','peak','db','overhead','missing','errors',
            'failed','sampled','attempts','save_count','save_ms','save_queries','save_p50','save_p95','save_p99','host',
            'mysql','deadlocks','lock_waits','lock_ms','confirmed','unknown_writes','write_errors','exam_calls']));
        foreach ($r['signals'] ?? [] as $k=>$hit) {
            unset($hit['source']);
            $out['signals'][$k]=$hit;
        }
        return $out;
    }

    public static function build($from,$to) {
        global $wpdb,$wp_version,$wp_object_cache;
        $now=time();
        $live=Olama_Operations::snapshot($now-299,$now+1);
        if (!$live) wp_die('Monitoring tables unavailable.');
        $edge=Olama_Cloudflare::data();
        $security=Olama_Assessment::security();
        $alerts=get_option('olama_ops_alerts',[]);
        $current=Olama_Assessment::evaluate($live,$edge,$security,$alerts);
        $summary=self::summary($from,$to);
        $within=static function($v) use ($from,$to){return $v['time']>=$from && $v['time']<$to;};
        $history=[];
        foreach (get_option('olama_ops_history',[]) as $r) {
            if ($r['from']>=$from && $r['time']<=$to) $history[]=self::window($r);
        }
        $incidents=[];
        foreach (get_option('olama_ops_incidents',[]) as $i) {
            if ($i['start']>=$to || ($i['end'] && $i['end']<$from)) continue;
            $item=['start'=>$i['start'],'end'=>$i['end'],'first'=>self::window($i['first']),'last'=>self::window($i['last']),
                'signals'=>self::window($i)['signals'] ?? [],'context'=>$i['context'] ?? []];
            $incidents[]=$item;
        }
        $changes=[];
        foreach (get_option('olama_ops_changes',[]) as [$t,$name,$old,$new]) {
            if ($t>=$from && $t<$to) $changes[]=$new==='Manual marker'?[$t,'Manual marker']:[$t,$name,$old,$new];
        }
        $rows=[];
        foreach ($edge['rows'] ?? [] as $r) if ($r['time']-900>=$from && $r['time']<=$to) $rows[]=$r;
        $table=$wpdb->prefix.'olama_performance_logs';
        $where=$wpdb->prepare('observed_at >= %d AND observed_at < %d',$from,$to);
        $counts=$wpdb->get_row("SELECT COUNT(*) retained,MIN(observed_at) first_seen,MAX(observed_at) last_seen,
            SUM(capture_id IS NULL) background,COUNT(db_ms) sql_timed,ROUND(AVG(db_ms),2) mean_sql_ms,
            ROUND(AVG(elapsed_ms)) mean_ms,MAX(elapsed_ms) worst_ms,SUM(http_status>=500) server_errors FROM $table WHERE $where",ARRAY_A);
        $traffic=$wpdb->get_results("SELECT category,COUNT(*) total,SUM(http_status=404) missing,
            ROUND(SUM(php_cpu_us)/1000) php_cpu_ms,ROUND(AVG(elapsed_ms)) mean_ms,MAX(elapsed_ms) worst_ms
            FROM $table WHERE $where GROUP BY category ORDER BY php_cpu_ms DESC",ARRAY_A);
        $exams=$wpdb->get_results("SELECT action_name,COUNT(*) calls,SUM(write_result='ok') confirmed,
            SUM(write_result IS NULL) unconfirmed,SUM(write_result!='ok') unsuccessful,
            ROUND(AVG(elapsed_ms)) mean_ms,MAX(elapsed_ms) worst_ms,SUM(disconnects) disconnects,SUM(image_errors) image_errors
            FROM $table WHERE $where AND action_name IN ('olama_exam_autosave','olama_exam_submit') GROUP BY action_name",ARRAY_A);
        $sessions=$wpdb->get_results("SELECT exam_id,COUNT(DISTINCT attempt_key) writers,
            SUM(action_name='olama_exam_autosave') autosaves,SUM(action_name='olama_exam_submit') submissions,
            SUM(write_result='ok') confirmed,SUM(write_result!='ok') unsuccessful,
            MAX(elapsed_ms) worst_ms,ROUND(AVG(elapsed_ms)) mean_ms
            FROM $table WHERE $where AND exam_id IS NOT NULL GROUP BY exam_id ORDER BY unsuccessful DESC,worst_ms DESC LIMIT 101",ARRAY_A);
        $sessions_cut=count($sessions)>100;
        $sessions=array_slice($sessions,0,100);
        foreach ($sessions as $index=>$session) {
            unset($sessions[$index]['exam_id']);
            $sessions[$index]['session_group']=$index+1;
        }
        $limit=Olama_Diagnostics::limits()['save_ms'];
        $slow=$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $table WHERE $where AND action_name='olama_exam_autosave' AND elapsed_ms>%d",$limit));
        $bottlenecks=$wpdb->get_results("SELECT category,observed_at,elapsed_ms,query_count,db_ms,php_cpu_us,
            peak_mb,http_status FROM $table WHERE $where ORDER BY elapsed_ms DESC LIMIT 20",ARRAY_A);
        $period_findings=[];
        $unknown=array_sum(array_column($exams,'unconfirmed'));
        $unsuccessful=array_sum(array_column($exams,'unsuccessful'));
        if ($summary['unsuccessful'] || $unsuccessful) $period_findings[]='Review unsuccessful exam operations against the stored attempts. Duplicate submissions may also be counted.';
        if ($unknown) $period_findings[]=$unknown.' retained exam calls lacked write confirmation. Verify attempt outcomes before counting them as successful.';
        if ($slow) $period_findings[]=$slow.' retained autosaves exceeded '.$limit.' ms. Compare the matching incident timelines with database and worker measurements.';
        if (!empty($counts['server_errors'])) $period_findings[]='Match the recorded HTTP 5xx responses with PHP and NGINX logs.';
        if (!$exams) $period_findings[]='No retained exam call details for this period. Consult the recorded trend totals for older activity.';
        if ($summary['coverage_percent']<75) $period_findings[]='Recorder history is incomplete. Avoid drawing conclusions about the entire period.';
        $summary['review']=$period_findings ?: ['No immediate issues identified in the retained request checks. Inspect the incident and alert history for other findings.'];
        $profiles=[];
        foreach ($wpdb->get_col("SELECT profile FROM $table WHERE $where AND profile IS NOT NULL ORDER BY observed_at DESC LIMIT 2000") as $json) {
            $p=json_decode($json,true);
            foreach (['duplicates','slow','cache_hits','cache_misses','truncated'] as $key) {
                if (isset($p[$key])) $profiles[$key]=($profiles[$key] ?? 0)+(int)$p[$key];
            }
        }
        $trends=[];
        foreach (get_option('olama_ops_trends',[]) as $point) if ($point['start']>=$from && $point['end']<=$to) $trends[]=$point;
        $evidence=$wpdb->get_results("SELECT observed_at,category,http_status,elapsed_ms,query_count,db_ms,peak_mb,php_cpu_us,logger_ms
            FROM $table WHERE $where ORDER BY observed_at DESC,id DESC LIMIT 5000",ARRAY_A);
        $redis='Unverified';
        if (wp_using_ext_object_cache() && is_callable([$wp_object_cache,'redis_status'])) {
            try { $redis=$wp_object_cache->redis_status()?'Connected':'Disconnected'; } catch (Throwable $e) {}
        }
        $items=$current['items'];
        unset($current['items']);
        return [
            'report'=>['schema_version'=>'2.1','generated_at'=>$now,'timezone'=>wp_timezone_string(),'period'=>['from'=>$from,'until_exclusive'=>$to],
                'privacy'=>'Anonymized request evidence. No free-text markers, raw URLs, user IDs or IP addresses.'],
            'executive_summary'=>$summary,'historical_comparison'=>$summary['previous'],
            'current'=>['snapshot'=>self::window($live),'system_health'=>$current,'recommended_actions'=>$items,
                'active_alerts'=>array_filter($alerts,static function($a){return in_array($a['state'],['Active','Acknowledged','Recovering'],true);}),
                'collector_status'=>$current['c'],'security_findings'=>$security,
                'security_review'=>$security ? Olama_Security_Intelligence::report($from,$to) : null,'server_health'=>$live['host'],
                'php_fpm'=>array_intersect_key($live['host'],array_flip(['workers','total','queue','peak_queue'])),
                'mysql'=>$live['mysql'],'redis'=>$redis,'wordpress'=>['version'=>$wp_version,'php'=>PHP_VERSION,'monitor'=>OLAMA_PERF_VERSION,
                'object_cache'=>wp_using_ext_object_cache(),'cron_disabled'=>defined('DISABLE_WP_CRON') && DISABLE_WP_CRON],
                'monitoring_configuration'=>['limits'=>Olama_Diagnostics::limits(),'settings'=>array_intersect_key(Olama_Performance_Monitor_Logger::get_settings(),
                    array_flip(['retention_limit','slow_threshold_ms','memory_warning_mb','critical_duration_ms'])),
                    'daily_time'=>get_option('olama_ops_hour','18:00'),'background'=>(bool)get_option('olama_ops_record'),'email'=>(bool)Olama_Notifications::settings()['enabled'],'daily'=>(bool)Olama_Notifications::settings()['digest'],'recorder'=>Olama_Recorder::diagnostics()]],
            'exam_health'=>$exams,'exam_groups'=>$sessions,'performance_bottlenecks'=>$bottlenecks,'traffic_analysis'=>$traffic,'database_profiles'=>$profiles,'cloudflare'=>$rows,
            'incidents'=>$incidents,'timeline'=>$history,'trends'=>$trends,'configuration_changes'=>$changes,
            'daily_reviews'=>array_values(array_filter(get_option('olama_ops_days',[]),$within)),
            'notification_history'=>array_values(array_filter(get_option('olama_ops_notifications',[]),$within)),
            'data_quality'=>['requests'=>$counts,'exam_groups_truncated'=>$sessions_cut,'evidence_truncated'=>($counts['retained'] ?? 0)>5000,'edge_intervals'=>count($rows),
                'notes'=>['Exam groups are anonymous per export and include only rows with an exam ID. Alert history retains 150 entries.', 'Current health describes the last five minutes at export time. Trends include whole recorded intervals only.',
                    'Request aggregates use retained rows including samples. SQL profiles cover up to 2000 latest profiles.',
                    'Up to 20 overlapping incidents include surrounding evidence. Timeline retains 60 checks. Security counts require permission.',
                    'Cloudflare zone estimates may be sampled. Missing observations do not imply success.']],
            'technical_evidence'=>$evidence,
        ];
    }
}
