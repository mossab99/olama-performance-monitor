<?php
defined('ABSPATH') || exit;

final class Olama_Alerts {
    public static function link($tab='actions') {
        if ($tab==='site-health') return admin_url('site-health.php');
        return admin_url($tab==='security'?'admin.php?page=olama-security-monitor':'admin.php?page=olama-performance-monitor&tab='.$tab);
    }

    public static function history($type,$title,$delivery='—',$severity=null) {
        $history=get_option('olama_ops_notifications',[]);
        array_unshift($history,['time'=>time(),'type'=>$type,'title'=>$title,'delivery'=>$delivery,'severity'=>$severity]);
        update_option('olama_ops_notifications',array_slice($history,0,150),false);
    }

    public static function check($r,$gap,$urgent=false) {
        $now=$r['time'];
        $alerts=Olama_Lock::read('alerts');
        $settings=Olama_Notifications::settings();
        $transitions=get_option('olama_ops_transitions',[]);
        $originalAlerts=$alerts;
        $c=Olama_Assessment::collectors($r,Olama_Cloudflare::data(),$now);
        if ($c['recorder']!=='Off') $c['recorder']=$gap>Olama_Recorder::LATE?'Delayed':'Current';
        $security=class_exists('Olama_Security_Health')?['scheduler'=>Olama_Security_Health::state()]:null;
        $findings=Olama_Assessment::findings($r,$c,$security);
        $seen=get_option('olama_ops_seen',[]);
        foreach (['host','edge','pool'] as $key) {
            if ($c[$key]==='Current') $seen[$key]=true;
            elseif (!empty($seen[$key]) && isset($findings[$key])) $findings[$key]['severity']='High';
        }
        update_option('olama_ops_seen',$seen,false);
        foreach (array_unique(array_merge(array_keys($findings),array_keys($alerts))) as $id) {
            $f=$findings[$id] ?? null;
            if (($f['severity'] ?? '')==='Info' || ($id==='recorder' && ($urgent || $c['recorder']==='Off'))) continue;
            $a=$alerts[$id] ?? [];
            if (($a['checked'] ?? 0)>=$now) continue;
            $rule=Olama_Notifications::rule($id,$settings);
            $closed=!$a || in_array($a['state'],['Recovered','Resolved'],true);
            $event=null;
            $changes=array_values(array_filter($transitions[$id] ?? [],static function($t) use ($now,$settings) {
                return $t>$now-$settings['window']*60;
            }));
            if ($f) {
                if ($closed) {
                    $a=['first'=>$now,'state'=>'Pending','streak'=>0,'sent'=>false,'finding'=>$f];
                    $changes[]=$now;
                } elseif ($a['state']==='Recovering') {
                    $a['state']=$a['prior'] ?? 'Active';
                    $changes[]=$now;
                }
                $critical=$f['severity']==='Critical';
                // An expedited exam check consumes real request rows. Do not use it
                // to confirm the same host reading or to advance recovery.
                if ($urgent && in_array($f['area'],['Server','Monitoring'],true)) continue;
                if ($id!=='recorder' && $now-($a['last'] ?? $now)>Olama_Recorder::LATE) $a['streak']=0;
                $a['streak']++;
                $a['last']=$now;
                unset($a['healthy']);
                if ($a['state']==='Pending') {
                    $a['finding']=$f;
                    if ($critical || $a['streak']>=$rule['confirm']) {
                        $a['state']='Active';
                        $event='Opened';
                    }
                } elseif (Olama_Assessment::RANK[$f['severity']]>Olama_Assessment::RANK[$a['finding']['severity']]) {
                    $a['finding']=$f;
                    $event='Escalated';
                } elseif ($a['state']==='Active' && $now-($a['attempt'] ?? $a['first'])>=$settings['reminder']*3600) {
                    $event='Reminder';
                }
            } else {
                if ($closed || $urgent) continue;
                $a['streak']=0;
                $observed=self::observed($id,$r,$c);
                if ($gap>Olama_Recorder::LATE || !$observed) unset($a['healthy']);
                if ($a['state']==='Pending') {
                    if ($observed) {
                        $changes[]=$now;
                        $transitions[$id]=array_slice($changes,-20);
                        if (count($changes)===$settings['flaps']) self::history('Flapping',$a['finding']['title']);
                    }
                    unset($alerts[$id]);
                    continue;
                }
                if ($observed) {
                    if ($a['state']!=='Recovering') {
                        $a['prior']=$a['state'];
                        $a['state']='Recovering';
                        $changes[]=$now;
                    }
                    $a['healthy']=$a['healthy'] ?? $now;
                    if ($now-$a['healthy']>=$rule['recover']*60) {
                        $a['state']='Recovered';
                        $a['end']=$now;
                        $event='Recovered';
                    }
                }
            }
            $a['checked']=$now;
            $transitions[$id]=array_slice($changes,-20);
            $flap=count($changes)>=$settings['flaps'];
            if ($flap && empty($a['flapping'])) self::history('Flapping',$a['finding']['title']);
            $a['flapping']=$flap;
            if ($event) {
                $f=$a['finding'];
                $level=$rule['severity']==='Automatic'?$f['severity']:$rule['severity'];
                $ref=$id.'-'.$a['first'];
                $recovered=$event==='Recovered';
                $body=$recovered?'Sustained healthy observations. '.$f['verify']:implode("\n",[$f['evidence'],$f['action'],$f['verify']]);
                $accepted=Olama_Notifications::submit($id,$level,$event,$ref,$f['title'],$body,$flap,$now-$a['first'],'',$a['sent']);
                if (!$recovered) {
                    $a['attempt']=$now;
                    if ($event!=='Reminder') $a['sent']=$a['sent'] || $accepted;
                }
                self::history($event,$f['title'],$accepted?'Accepted by transport':'See Notifications',$f['severity']);
            }
            $alerts[$id]=$a;
        }
        update_option('olama_ops_transitions',$transitions,false);
        if ($alerts!==$originalAlerts && !update_option('olama_ops_alerts',$alerts,false) && Olama_Lock::read('alerts')!==$alerts) {
            throw new Olama_Recorder_Error('Incident history unavailable');
        }
    }

    private static function observed($id,$r,$c) {
        switch ($id) {
            case 'writes': case 'unknown': return !empty($r['confirmed']);
            case 'delays': return !empty($r['save_count']);
            case 'queue': case 'pool': return $c['pool']==='Current';
            case 'host': case 'edge': case 'recorder': return $c[$id]==='Current';
            case 'heartbeat': return class_exists('Olama_Security_Health');
            case 'resources': return isset($r['host']['cpu'],$r['host']['ram']);
            case 'disk': return isset($r['host']['disk']);
            case 'sql': return !empty($r['mysql']) && $r['db']!==null;
            default: return !empty($r['n']);
        }
    }

    public static function transition($id,$stamp,$state) {
        Olama_Lock::run('tick',static function() use ($id,$stamp,$state) {
            $alerts=Olama_Lock::read('alerts');
            if (!isset($alerts[$id]) || $alerts[$id]['first']!==$stamp ||
                !in_array($state,['Acknowledged','Resolved'],true) ||
                !in_array($alerts[$id]['state'],['Pending','Active','Acknowledged','Recovering'],true) ||
                ($state==='Acknowledged' && $alerts[$id]['state']!=='Active')) return;
            $alerts[$id]['state']=$state;
            $alerts[$id]['reviewed']=time();
            update_option('olama_ops_alerts',$alerts,false);
            if ($state==='Resolved') {
                Olama_Notifications::resolved($id,$alerts[$id]);
            }
            self::history($state,$alerts[$id]['finding']['title']);
        },2);
    }

    public static function digest($status=null) {
        global $wpdb;
        $s=Olama_Notifications::settings();
        $now=time();
        $events=$wpdb->get_results($wpdb->prepare("SELECT `signal`,severity,event,COUNT(*) AS n,
            SUM(status='Suppressed') AS suppressed, MAX(duration) AS longest
            FROM ".Olama_Notifications::table()." WHERE stamp>%d AND event NOT IN ('Test','Digest')
            GROUP BY `signal`,severity,event",$now-86400),ARRAY_A);
        $new=$resolved=$longest=$suppressed=0;
        $levels=$opened=$active=$actions=$included=[];
        foreach ($events as $e) {
            $id=$e['signal'];
            if (!self::in_digest($id,$e['severity'],$s)) continue;
            $included[$id]=true;
            $suppressed+=$e['suppressed'];
            $longest=max($longest,$e['longest']);
            if (in_array($e['event'],['Resolved','Recovered'],true)) $resolved+=$e['n'];
            if ($e['event']==='Opened') {
                $opened[$id]=($opened[$id] ?? 0)+$e['n'];
                $new+=$e['n'];
                $levels[$e['severity']]=($levels[$e['severity']] ?? 0)+$e['n'];
            }
        }
        foreach (get_option('olama_ops_alerts',[]) as $id=>$a) {
            $rule=Olama_Notifications::rule($id,$s);
            $level=$rule['severity']==='Automatic'?$a['finding']['severity']:$rule['severity'];
            if (!self::in_digest($id,$level,$s) || !in_array($a['state'],['Active','Acknowledged','Recovering'],true)) continue;
            $active[]=Olama_Notifications::SIGNALS[$id] ?? $id;
            $actions[]=$a['finding']['action'];
            $longest=max($longest,$now-$a['first']);
        }
        if (!$included && !$active && !$s['empty']) return '';
        $history=get_option('olama_ops_history',[]);
        $last=end($history);
        if (!$status) $status=$last && $now-$last['time']<=Olama_Recorder::LATE?
            Olama_Assessment::evaluate($last,Olama_Cloudflare::data(),null,get_option('olama_ops_alerts',[]))['status']:'Insufficient data';
        $d=Olama_Recorder::diagnostics();
        $names=static function($items) {
            $out=[];
            foreach ($items as $key=>$n) $out[]=(Olama_Notifications::SIGNALS[$key] ?? $key).' ('.$n.')';
            return implode(', ',$out) ?: 'None';
        };
        return implode("\n",[
            'Last 24 hours · '.$status,
            'Recorder · last success '.$d['Last success'].' · overdue '.$d['Overdue by'].' · consecutive failures '.$d['Consecutive failures'],
            'New · '.$new.' · '.$names($levels),
            'Signals · '.$names($opened),
            'Unresolved · '.count($active).' · '.implode(', ',$active),
            'Resolved or recovered · '.$resolved.' · longest incident '.ceil($longest/60).' min',
            'Recurring · '.$names(array_filter($opened,static function($n){return $n>1;})),
            'PHP queue incidents opened · '.($opened['queue'] ?? 0),
            'Suppressed · '.$suppressed,
            'Next steps · '.implode(' ',array_slice(array_unique($actions),0,4) ?: ['Review the Action Center and check recorder coverage.'])
        ]);
    }

    private static function in_digest($id,$level,$s) {
        return !empty($s[$level]) && Olama_Notifications::rule($id,$s)['mode']!=='Dashboard';
    }

    public static function daily() {
        Olama_Lock::run('daily',static function() {
            self::review();
        });
    }

    private static function review() {
        $now=current_datetime();
        $date=$now->format('Y-m-d');
        if ($now->format('H:i')<get_option('olama_ops_hour','18:00') || Olama_Lock::read('digest_date','')===$date) return;
        $last=$now->getTimestamp();
        $first=$last-DAY_IN_SECONDS;
        $summary=Olama_Report::summary($first,$last);
        $text=wp_date('M j H:i',$first).' – '.wp_date('M j H:i',$last)."\n".$summary['interpretation']."\n".
            $summary['coverage_minutes'].' recorded minutes · '.$summary['requests'].' retained requests · '.
            $summary['saves'].' autosaves · '.$summary['unsuccessful'].' unsuccessful exam operations.'."\n".
            $summary['critical'].' critical alerts opened or escalated · '.$summary['recovered'].' recoveries.';
        $lines=[];
        $text.="\nCoverage ".round($summary['coverage_percent']).'%. ';
        $observed=get_option('olama_ops_history',[]);
        $recent=end($observed);
        $status='Insufficient data';
        if ($recent && $last-$recent['time']<=Olama_Recorder::LATE) {
            $assessment=Olama_Assessment::evaluate($recent,Olama_Cloudflare::data(),null,get_option('olama_ops_alerts',[]));
            $status=$assessment['status'];
            $text.='Latest check · '.$status.' · '.$assessment['summary'];
        } else $text.='No recent recorder check. Verify background monitoring and WP-Cron.';
        foreach (get_option('olama_ops_alerts',[]) as $a) {
            if (in_array($a['state'],['Active','Acknowledged','Recovering'],true)) {
                $f=$a['finding'];
                $lines[Olama_Assessment::RANK[$f['severity']]][]=$f['severity'].' · '.$f['title'].' — '.$f['action'];
            }
        }
        krsort($lines);
        $lines=array_merge([], ...array_values($lines));
        $text.="\n".($lines?implode("\n",array_slice($lines,0,6)):'No outstanding recorder alerts. Check coverage before concluding all systems are healthy.');
        $days=get_option('olama_ops_days',[]);
        array_unshift($days,['time'=>$last,'status'=>$status,'body'=>$text,'summary'=>$summary]);
        update_option('olama_ops_days',array_slice($days,0,30),false);
        update_option('olama_ops_digest_date',$date,false);
        $s=Olama_Notifications::settings();
        if ($s['digest']) {
            $digest=self::digest($status);
            if ($digest!=='') Olama_Notifications::submit('digest','Watch','Digest',$date,$date,$digest);
        }
    }
}
