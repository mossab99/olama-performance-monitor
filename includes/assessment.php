<?php
defined('ABSPATH') || exit;

/** One vocabulary for the overview, notifications and exported evidence. */
final class Olama_Assessment {
    const WEIGHTS = ['Exams'=>30,'Website'=>20,'Server'=>15,'Database'=>15,'Traffic'=>10,'Monitoring'=>10];
    const RANK = ['Info'=>0,'Watch'=>1,'High'=>2,'Critical'=>3];

    public static function collectors($r,$edge,$now) {
        $cursor=(int)get_option('olama_ops_regular',get_option('olama_ops_cursor',0));
        $enabled=get_option('olama_ops_record') || Olama_Performance_Monitor_Logger::is_currently_enabled();
        $latest=$edge['rows'] ?? [];
        $last=end($latest);
        return [
            'recorder'=>!$enabled?'Off':(!$cursor?'Waiting':($now-$cursor>Olama_Recorder::LATE?'Delayed':'Current')),
            'last_check'=>$cursor ?: null,
            'host'=>empty($r['host'])?'Missing or stale':'Current',
            'pool'=>isset($r['host']['queue'])?'Current':'Unavailable',
            'edge'=>!$edge?'Unavailable':(($edge['status'] ?? '')!=='OK'?'Error':
                ($now-($edge['checked'] ?? 0)>1800 || $now-($last['time'] ?? 0)>2400?'Stale':'Current')),
            'edge_end'=>$last['time'] ?? null,
        ];
    }

    public static function security($include_targets=false) {
        global $wpdb;
        if (!class_exists('Olama_Security_Events') || !current_user_can(apply_filters('olama_security_capability','manage_options'))) return null;
        $table=$wpdb->prefix.'olama_security_events';
        if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($table)))!==$table) return null;
        $counts=Olama_Security_Events::counts();
        $groups=Olama_Security_Guidance::plan();
        $counts['plan']=Olama_Security_Guidance::summary($groups);
        if ($include_targets) {
            foreach ($groups as $key=>$rows) $counts['plan'][$key]['target']=$rows[0]['object_key'];
        }
        if (class_exists('Olama_Security_Health')) $counts['scheduler']=Olama_Security_Health::state();
        return $counts;
    }

    public static function findings($r,$c,$security=null) {
        $items=[];
        $add=static function($id,$area,$severity,$title,$evidence,$action,$verify,$tab) use (&$items) {
            $confidence=in_array($id,['probe','missing','burst','login','rpc','unknown'],true)?'Pattern only':'Direct observation';
            $items[$id]=compact('area','severity','title','evidence','action','verify','tab','confidence');
        };
        $h=$r['host'];
        $s=$r['signals'];
        $limits=Olama_Diagnostics::limits();
        $settings=Olama_Performance_Monitor_Logger::get_settings();
        if ($r['failed']) {
            $serious=($r['write_errors'] ?? 0)>0;
            $add('writes','Exams',$serious?'Critical':'High',$serious?'Exam write failure reported':'Exam operation needs review',
                $r['failed'].' unsuccessful operations. This can include duplicate or rejected submissions.',
                'Check the stored attempt and submission status before asking a student to retry.',
                'Confirm the saved answers and final status for each affected attempt.','exams');
        }
        if (!empty($r['unknown_writes'])) $add('unknown','Exams','Watch','Some writes lack confirmation',
            $r['unknown_writes'].' calls have no outcome. HTTP success alone cannot verify a save.',
            'Check the exam engine integration and compare the attempt records.','Check that new saves report an outcome.','exams');
        if (isset($s['slow']) || isset($s['extreme'])) {
            $hit=$s['slow'] ?? $s['extreme'];
            $near=[];
            foreach (['probe'=>'possible scanning','missing'=>'404 burst','sql_delay'=>'SQL delay','burst'=>'traffic burst'] as $k=>$label) {
                if (isset($s[$k]) && abs($s[$k]['first']-$hit['first'])<=30) $near[]=$label;
            }
            $add('delays','Exams','High','Students may experience delayed saves',
                $hit['count'].' slow exam calls in '.$hit['seconds'].' s.'.($near?' Within 30 s of '.implode(', ',$near).'. Cause unconfirmed.':''),
                'Check the incident timeline against the PHP queue and database waits.','Review the next active exam window for normal save times.','incidents');
        }
        if ($r['errors']) $add('http','Website',$r['errors']>=3?'Critical':'High','Server errors reached visitors',
            $r['errors'].' recorded HTTP 5xx responses.','Match the timestamps with PHP and NGINX errors.','Confirm successful responses on affected pages.','dashboard');
        if ($r['worst'] >= $settings['critical_duration_ms'] || ($r['n']>=5 && $r['latency'] >= $settings['slow_threshold_ms'])) {
            $add('latency','Website','High','Slow page or request','Mean '.$r['latency'].' ms, worst '.$r['worst'].' ms.',
                'Review the slowest operations and their frequency.','Repeat the same workload and compare response times.','dashboard');
        }
        if (!empty($h['cpu_pressure']) || ($h['peak_ram'] ?? 0)>=$limits['ram'] || $r['peak']>=$settings['memory_warning_mb']) {
            $resource=!empty($h['cpu_pressure'])?'CPU stayed above '.$limits['cpu'].'% for 15 seconds':
                (($h['peak_ram'] ?? 0)>=$limits['ram']?'Server memory reached '.$h['peak_ram'].'%':'PHP memory reached '.$r['peak'].' MB');
            $add('resources','Server','High',$resource,
                'Peak host CPU '.($h['peak_cpu'] ?? '—').'%, RAM '.($h['peak_ram'] ?? '—').'%, PHP memory '.($r['peak'] ?? '—').' MB.',
                'Compare busy processes, swap activity and request volume before resizing.','Check two fresh host samples under similar load.','health');
        }
        if (($h['disk'] ?? 0)>=90) $add('disk','Server','High','Disk space is running low',
            $h['disk'].'% of the collector volume is used.','Review storage usage and backup retention with the server administrator.',
            'Confirm that free space has increased.','health');
        if (($h['peak_queue'] ?? 0)>0) $add('queue','Server','High','PHP requests queued',
            'Peak queue '.$h['peak_queue'].'.','Inspect slow requests and worker capacity.','Confirm the queue clears while traffic continues.','health');
        $mysql=array_column($r['mysql'] ?? [],'Value','Variable_name');
        if (isset($s['sql_delay']) || !empty($r['deadlocks']) || !empty($mysql['Innodb_row_lock_current_waits'])) {
            $add('sql','Database','High','Database delays or locks observed',
                (int)($s['sql_delay']['count'] ?? 0).' slow SQL totals, '.(int)($r['deadlocks'] ?? 0).' deadlocks, '.(int)($mysql['Innodb_row_lock_current_waits'] ?? 0).' active lock waits.',
                'Review timed operations and server-wide lock counters.','Check for new waits and repeat the affected operation.','database');
        }
        foreach (['probe'=>'Possible automated scanning','missing'=>'Burst of missing pages','rpc'=>'Repeated XML-RPC requests','login'=>'Repeated login requests','burst'=>'Request volume spike'] as $key=>$title) {
            if (isset($s[$key])) {
                $hit=$s[$key];
                $add($key,'Traffic','Watch',$title,$hit['count'].' requests in '.$hit['seconds'].' s.',
                    'Check the affected paths and compare with Cloudflare events before changing rules.','Check whether the pattern repeats or affects exam latency.','traffic');
            }
        }
        foreach (['host'=>'VPS collector','edge'=>'Cloudflare analytics','pool'=>'PHP pool status','recorder'=>'Incident recorder'] as $key=>$title) {
            if ($c[$key]==='Current' || ($key==='pool' && $c['host']!=='Current')) continue;
            $steps=[
                'host'=>['Ask the host to check olama-host.service and confirm the site PHP account can read the correct host.json.','Check that the reading is less than 90 seconds old and the pool matches this site.'],
                'edge'=>['Check olama-edge.timer, then verify this site has read access to the intended zone’s edge.json.','Confirm the latest poll reports OK and a new interval appears within 15 minutes.'],
                'pool'=>['Confirm the collector targets the PHP-FPM port and status path configured for this site.','Verify the worker count and queue appear on Server health.'],
                'recorder'=>[$c[$key]==='Off'?'Enable background recording in Settings for continuous checks.':'Open Site Health and check for missed events or loopback errors. Have the host confirm due WordPress jobs run every minute for this site.',
                    'Refresh after two minutes. The recorder timestamp should advance and stay within 150 seconds of now.'],
            ];
            $add($key,'Monitoring',in_array($c[$key],['Error','Stale','Delayed'],true)?'High':'Watch',$title.' · '.$c[$key],
                $key==='recorder' && $c['last_check']?'Last recorder check '.wp_date('M j H:i:s',$c['last_check']):'No reliable current reading.',
                $steps[$key][0],$steps[$key][1],['edge'=>'cloudflare','recorder'=>$c[$key]==='Off'?'settings':'site-health'][$key] ?? 'health');
        }
        if ($r['n'] && $r['db']===null) $add('timing','Database','Info','SQL timing unavailable','Query count alone cannot establish database cost.',
            'If requests are slow, run a short low-rate profile outside exams.','Review the timed rows and disable profiling afterwards.','database');
        if (!empty($security['scheduler']['stale'])) {
            $add('heartbeat','Monitoring','High','Security scans may be delayed','The security heartbeat is overdue.',
                'Check Site Health for missed jobs and verify the scheduler for this WordPress installation before queuing more scans.',
                'Confirm the heartbeat advances and the waiting scan completes.','security');
        }
        foreach ($security['plan'] ?? [] as $key=>$group) {
            $level=['CRITICAL'=>'Critical','HIGH'=>'High','WARNING'=>'Watch'][$group['severity']] ?? 'Watch';
            $add('security_'.$key,'Security',$level,$group['title'].' ('.$group['count'].')',
                $group['escalate'],$group['action'],$group['verify'],'security');
            if (isset($group['target'])) $items['security_'.$key]['target']=$group['target'];
        }
        return $items;
    }

    public static function evaluate($r,$edge,$security=null,$pending=[]) {
        $c=self::collectors($r,$edge,time());
        $items=self::findings($r,$c,$security);
        $baseline=[];
        foreach (get_option('olama_ops_history',[]) as $point) {
            if ($point['time']>$r['from'] || $point['time']<$r['from']-3600 || !empty($point['reasons']) ||
                ($point['save_count'] ?? 0)<3 || !$point['save_ms']) continue;
            if (abs($point['attempts']-$r['attempts'])<=max(2,$r['attempts']*.3)) $baseline[]=$point['save_ms'];
        }
        if (count($baseline)>=3 && $r['save_count']>=5) {
            sort($baseline);
            $typical=$baseline[(int)floor(count($baseline)/2)];
            if ($r['save_ms']>max($typical*1.5,$typical+150)) {
                $items['trend']=['confidence'=>'Comparable windows','area'=>'Exams','severity'=>'Watch','title'=>'Autosaves are slowing down',
                    'evidence'=>'Current mean '.$r['save_ms'].' ms versus '.$typical.' ms in comparable quiet windows.',
                    'action'=>'Compare exam traffic and worker queues before the next session.',
                    'verify'=>'Check whether the next five minutes return to baseline.','tab'=>'compare'];
            }
        }
        foreach ($pending as $k=>$alert) {
            if (in_array($alert['state'],['Recovered','Resolved'],true)) continue;
            if (!isset($items[$k])) {
                $items[$k]=$alert['finding'];
                $items[$k]['recheck']=true;
            }
            if (self::RANK[$alert['finding']['severity']]>self::RANK[$items[$k]['severity']]) {
                $items[$k]=$alert['finding']+['recheck'=>true];
            }
            if (self::RANK[$alert['finding']['severity']]>=self::RANK[$items[$k]['severity']]) {
                $items[$k]['state']=$alert['state'];
            }
        }
        uasort($items,static function($a,$b){return self::RANK[$b['severity']]<=>self::RANK[$a['severity']];});
        $coverage=[
            'Exams'=>(!empty($r['confirmed']) || !empty($r['failed'])) && empty($r['unknown_writes']),
            'Website'=>!empty($r['n']),
            'Server'=>$c['host']==='Current' && isset($r['host']['cpu'],$r['host']['ram']),
            'Database'=>!empty($r['mysql']) && $r['db']!==null,
            'Traffic'=>$c['edge']==='Current',
            'Monitoring'=>$c['recorder']==='Current',
        ];
        $details=[
            'Exams'=>!empty($r['failed'])?$r['failed'].' unsuccessful calls':(empty($r['exam_calls'])?'No recent writes':(int)$r['confirmed'].' confirmed writes'),
            'Website'=>$r['n']?'Mean '.$r['latency'].' ms':'No recent requests',
            'Server'=>$c['host']==='Current'?($c['pool']==='Current'?'PHP queue '.(int)$r['host']['queue']:'Pool unavailable'):'No fresh reading',
            'Database'=>$r['db']!==null?'Mean SQL '.$r['db'].' ms':'Timing unavailable',
            'Traffic'=>$c['edge']==='Current'?'Cloudflare connected':'Cloudflare '.strtolower($c['edge']),
            'Monitoring'=>'Recorder '.strtolower($c['recorder']),
        ];
        $total=$measured=$worst=0;
        $areas=[];
        foreach (self::WEIGHTS as $area=>$weight) {
            $level=0;
            $reason='';
            foreach ($items as $i) {
                if ($i['area']===$area && self::RANK[$i['severity']]>$level) {
                    $level=self::RANK[$i['severity']];
                    $reason=$i['title'];
                }
            }
            $worst=max($worst,$level);
            $deduction=round($weight*[0,.25,.65,1][$level],1);
            $total+=$deduction;
            if ($coverage[$area]) $measured+=$weight;
            $state=$level?['','Watch','High','Critical'][$level]:($coverage[$area]?'Normal':($area==='Exams' && empty($r['exam_calls'])?'Idle':'Unknown'));
            $areas[$area]=compact('weight','deduction','state','reason')+['detail'=>$details[$area]];
        }
        // Missing SQL timing or idle exams should not conceal a known failure.
        $eligible=$measured>=70 && $coverage['Website'] && $coverage['Monitoring'];
        if ($security!==null) {
            $level=0;
            $reason='';
            foreach ($items as $item) {
                if ($item['area']==='Security' && self::RANK[$item['severity']]>$level) {
                    $level=self::RANK[$item['severity']];
                    $reason=$item['title'];
                }
            }
            $worst=max($worst,$level);
            $areas['Security']=['weight'=>0,'deduction'=>0,'reason'=>$reason,'state'=>['No open alerts','Watch','High','Critical'][$level],
                'detail'=>$security['CRITICAL'].' critical · '.$security['HIGH'].' high'];
        }
        $score=$eligible ? (int)round(100-$total) : null;
        if ($score!==null) $score=min($score,[100,89,74,49][$worst]);
        if ($worst===3 || ($score!==null && $score<50)) $status='Critical';
        elseif ($worst===2 || ($score!==null && $score<75)) $status='Degraded';
        elseif ($worst===1 || ($score!==null && $score<90)) $status='Needs attention';
        elseif ($score===null) $status='Insufficient data';
        else $status=$measured===100?'Healthy':'Stable where measured';
        if ($score===null && !$worst && $coverage['Website'] && $coverage['Server'] && $coverage['Monitoring']) $status='Stable where measured';
        $confidence=$measured>=90?'High':($measured>=70?'Partial':'Low');
        $summary=$worst?reset($items)['title']:($score===null?'Check monitoring coverage before relying on this assessment.':'No urgent issues in the observed workload.');
        if ($worst && !empty(reset($items)['recheck'])) $summary.=' · Recovery unconfirmed';
        if (!$worst && empty($r['n'])) $summary='No recent request data. Verify collection with a test request.';
        if (!$worst && $areas['Exams']['state']==='Idle' && $coverage['Monitoring'] && $coverage['Server'] && $coverage['Website']) {
            $summary='No urgent infrastructure issues observed. Exam reliability is unverified while exams are idle.';
        }
        $readiness=$areas['Exams']['state'];
        if ($readiness==='Normal' && $c['pool']!=='Current') $readiness='Check infrastructure';
        if (in_array($readiness,['Normal','Idle'],true) && ($worst>=2 || !$coverage['Monitoring'] || !$coverage['Server'])) $readiness='Check infrastructure';
        return compact('score','status','summary','confidence','measured','areas','items','readiness','c');
    }
}
