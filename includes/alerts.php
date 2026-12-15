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

    public static function send($type,$title,$body) {
        $accepted=wp_mail(get_option('admin_email'),'Olama · '.$type.' · '.$title,
            $body."\n\n".self::link());
        self::history($type,$title,$accepted?'Accepted by WordPress':'Failed');
        return $accepted;
    }

    public static function check($r,$gap) {
        $now=$r['time'];
        $alerts=get_option('olama_ops_alerts',[]);
        $c=Olama_Assessment::collectors($r,Olama_Cloudflare::data(),$now);
        if ($gap>150 && $c['recorder']!=='Off') $c['recorder']='Delayed';
        $findings=Olama_Assessment::findings($r,$c);
        // Missing integrations become high priority only after a previously good reading.
        $seen=get_option('olama_ops_seen',[]);
        foreach (['host','edge','pool'] as $key) {
            if ($c[$key]==='Current') $seen[$key]=true;
            elseif (!empty($seen[$key]) && isset($findings[$key])) $findings[$key]['severity']='High';
        }
        update_option('olama_ops_seen',$seen,false);
        $mail=get_option('olama_ops_mail');
        foreach ($findings as $id=>$f) {
            if ($f['severity']==='Info' || $c['recorder']==='Off' && $id==='recorder') continue;
            $old=$alerts[$id] ?? null;
            if ($id==='queue' && !empty($r['host']['queue']) && $old && $old['state']!=='Resolved' && $old['streak']>=1 && $old['last']>=$r['from']-5) {
                $f['severity']='Critical';
                $f['title']='PHP requests are still queuing';
            }
            $new=!$old || in_array($old['state'],['Recovered','Resolved'],true);
            $up=!$new && Olama_Assessment::RANK[$f['severity']]>Olama_Assessment::RANK[$old['finding']['severity']];
            if ($new || $up) {
                $old=['first'=>$now,'state'=>'Active','streak'=>0,'sent'=>false,'finding'=>$f];
                self::history($up?'Escalated':'Opened',$f['title'],'—',$f['severity']);
            }
            if ($old['finding']['severity']===$f['severity']) $old['finding']=$f;
            $old['last']=$now;
            $old['quiet']=0;
            $old['streak']++;
            $urgent=$f['severity']==='Critical';
            $persistent=$f['severity']==='High' && ($old['streak']>=2 || $id==='writes' || $id==='recorder');
            if ($mail && !$old['sent'] && ($urgent || $persistent) && $now-($old['attempt'] ?? 0)>=300) {
                $old['attempt']=$now;
                $old['sent']=self::send($f['severity'],$f['title'],$f['evidence']."\n".$f['action']."\n".$f['verify']);
            }
            $alerts[$id]=$old;
        }
        foreach ($alerts as $id=>$a) {
            if (isset($findings[$id]) || in_array($a['state'],['Recovered','Resolved'],true)) continue;
            $area=$a['finding']['area'];
            $alerts[$id]['streak']=0;
            $observed=$area==='Monitoring' || !empty($r['n']);
            if ($area==='Exams') $observed=!empty($r['confirmed']);
            if ($area==='Server') $observed=$c['host']==='Current';
            if ($area==='Database') $observed=!empty($r['mysql']) && $r['db']!==null;
            if (in_array($id,['queue','pool'],true) && $c['pool']!=='Current') $observed=false;
            if ($id==='recorder' && $c['recorder']!=='Current') $observed=false;
            if (!$observed) continue;
            $alerts[$id]['quiet']++;
            if ($alerts[$id]['quiet']<2) continue;
            $alerts[$id]['state']='Recovered';
            $alerts[$id]['end']=$now;
            if ($mail && $a['sent']) self::send('Recovered',$a['finding']['title'],'Two observed windows cleared the signal. '.$a['finding']['verify']);
            else self::history('Recovered',$a['finding']['title']);
        }
        update_option('olama_ops_alerts',$alerts,false);
    }

    public static function transition($id,$stamp,$state) {
        $alerts=get_option('olama_ops_alerts',[]);
        if (!isset($alerts[$id]) || $alerts[$id]['first']!==$stamp ||
            !in_array($state,['Acknowledged','Resolved'],true) ||
            !in_array($alerts[$id]['state'],['Active','Acknowledged'],true)) return;
        $alerts[$id]['state']=$state;
        $alerts[$id]['reviewed']=time();
        update_option('olama_ops_alerts',$alerts,false);
        self::history($state,$alerts[$id]['finding']['title']);
    }

    public static function daily() {
        $now=current_datetime();
        $date=$now->format('Y-m-d');
        if ($now->format('H:i')<get_option('olama_ops_hour','18:00') || get_option('olama_ops_digest_date')===$date) return;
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
        if ($recent && $last-$recent['time']<=150) {
            $assessment=Olama_Assessment::evaluate($recent,Olama_Cloudflare::data(),null,get_option('olama_ops_alerts',[]));
            $status=$assessment['status'];
            $text.='Latest check · '.$status.' · '.$assessment['summary'];
        } else $text.='No recent recorder check. Verify background monitoring and WP-Cron.';
        foreach (get_option('olama_ops_alerts',[]) as $a) {
            if (in_array($a['state'],['Active','Acknowledged'],true)) {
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
        if (get_option('olama_ops_daily')) self::send('Daily review',$date,$text);
    }
}
