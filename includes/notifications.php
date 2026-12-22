<?php
defined('ABSPATH') || exit;

final class Olama_Notifications {
    const SIGNALS=[
        'recorder'=>'Incident recorder delayed','queue'=>'PHP requests queued','delays'=>'Delayed saves',
        'writes'=>'Exam writes','unknown'=>'Unconfirmed writes','http'=>'Server errors','latency'=>'Slow requests',
        'resources'=>'Server resources','disk'=>'Disk space','sql'=>'SQL delays','probe'=>'Scanning',
        'missing'=>'Missing pages','rpc'=>'XML-RPC','login'=>'Logins','burst'=>'Traffic spike',
        'host'=>'VPS collector','pool'=>'PHP pool status','edge'=>'Cloudflare','heartbeat'=>'Security heartbeat',
        'security'=>'Critical security events'
    ];
    const DEFAULTS=[
        'enabled'=>0,'recipients'=>'','High'=>1,'Critical'=>1,'Watch'=>1,'recovery'=>0,
        'digest'=>0,'empty'=>0,'retention'=>30,'hourly'=>5,'daily'=>10,'reserve'=>1,
        'cooldown'=>60,'reminder'=>6,'flaps'=>3,'window'=>60,'breaker'=>3,'reset'=>60,'rules'=>[]
    ];
    public static function settings() {
        return get_option('olama_ops_policy',[])+self::DEFAULTS;
    }
    public static function rule($id,$s) {
        return ($s['rules'][$id] ?? [])+['mode'=>'Immediate','severity'=>'Automatic','confirm'=>$id==='security'?1:3,'recover'=>10,'cooldown'=>0];
    }
    public static function table() {
        global $wpdb;
        return $wpdb->prefix.'olama_monitor_mail';
    }
    public static function install() {
        global $wpdb;
        if (get_option('olama_ops_mail_schema')) return;
        require_once ABSPATH.'wp-admin/includes/upgrade.php';
        $table=self::table();
        dbDelta("CREATE TABLE $table (
            id bigint unsigned NOT NULL AUTO_INCREMENT,
            stamp bigint unsigned NOT NULL,
            `signal` varchar(48) NOT NULL,
            severity varchar(12) NOT NULL,
            event varchar(24) NOT NULL,
            ref varchar(96) NOT NULL,
            recipient text NOT NULL,
            status varchar(24) NOT NULL,
            reason varchar(80) NOT NULL,
            charged tinyint unsigned NOT NULL DEFAULT 0,
            duration int unsigned NOT NULL DEFAULT 0,
            PRIMARY KEY  (id),
            KEY recent (stamp),
            KEY budget (charged,stamp),
            KEY signal_time (`signal`,stamp),
            KEY transport (status,id)
        ) ".$wpdb->get_charset_collate().";");
        if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($table)))===$table) {
            // Legacy opt-ins must never turn on the new service.
            update_option('olama_ops_mail',0,false);
            update_option('olama_ops_daily',0,false);
            update_option('olama_ops_mail_schema',1,true);
        }
    }
    public static function clean() {
        global $wpdb;
        $before=time()-DAY_IN_SECONDS*max(2,(int)self::settings()['retention']);
        if (!get_option('olama_ops_mail_schema')) return;
        $wpdb->query('DELETE FROM '.self::table().' WHERE stamp < '.$before.' ORDER BY stamp LIMIT 200');
    }
    public static function stats() {
        global $wpdb;
        $now=time();
        return $wpdb->get_row($wpdb->prepare("SELECT COUNT(*) AS total,
            COALESCE(SUM(stamp>%d AND charged=1),0) AS hourly, SUM(charged) AS daily,
            SUM(status='Suppressed') AS suppressed, MAX(IF(charged=1,stamp,NULL)) AS latest
            FROM ".self::table()." WHERE stamp>%d",$now-3600,$now-86400),ARRAY_A);
    }
    public static function resolved($id,$alert) {
        if (!get_option('olama_ops_mail_schema')) return;
        self::log(['stamp'=>time(),'signal'=>$id,'severity'=>$alert['finding']['severity'],
            'event'=>'Resolved','ref'=>$id.'-'.$alert['first'],'recipient'=>'','status'=>'Local',
            'reason'=>'Administrator review','duration'=>max(0,time()-$alert['first'])]);
    }

    private static function log($row) {
        global $wpdb;
        if (!$wpdb->insert(self::table(),$row)) return false;
        return $wpdb->insert_id;
    }

    /** Charge before transport. A killed worker leaves an uncertain, still charged submission. */
    public static function submit($signal,$severity,$event,$ref,$title,$body,$flapping=false,$duration=0,$fallback='',$original=false) {
        global $wpdb;
        if (!get_option('olama_ops_mail_schema')) return false;
        $row=['stamp'=>time()]+compact('signal','severity','event','ref','duration');
        $id=Olama_Lock::run('budget',static function() use (&$row,$original,$flapping,$fallback,$wpdb,$signal,$severity,$event,$ref) {
            $row['stamp']=$stamp=time();
            $s=Olama_Lock::read('policy')+self::DEFAULTS;
            // Enforce absolute ceilings even when options were edited outside the UI.
            $s['daily']=min(100,(int)$s['daily']);
            $s['hourly']=min(50,(int)$s['hourly']);
            $s['reserve']=max(0,(int)$s['reserve']);
            $rule=self::rule($signal,$s);
            $recipients=$s['recipients'] ?: ($fallback ?: get_option('admin_email'));
            $to=array_unique(array_filter(preg_split('/[,\s]+/',(string)$recipients),'is_email'));
            $row['recipient']=implode(',',array_slice($to,0,5));
            $reason=$event==='Recovered' && !$original?'No accepted opening':self::reason($row,$s,$rule,$flapping);
            if (!Olama_Lock::owns('budget')) return false;
            if ($reason) {
                self::log($row+['status'=>'Suppressed','reason'=>$reason]);
                return 0;
            }
            // Fence an automatic wpdb reconnect between the budget read and the INSERT.
            $inserted=$wpdb->query($wpdb->prepare("INSERT INTO ".self::table()."
                (stamp,`signal`,severity,event,ref,recipient,status,reason,charged,duration)
                SELECT %d,%s,%s,%s,%s,%s,'Unconfirmed','',1,%d FROM DUAL
                WHERE IS_USED_LOCK(%s)=CONNECTION_ID()",
                $stamp,$signal,$severity,$event,$ref,$row['recipient'],$row['duration'],Olama_Lock::name('budget')));
            return $inserted===1?$wpdb->insert_id:false;
        },2);
        if ($id===false) self::log($row+['recipient'=>'','status'=>'Suppressed','reason'=>'Budget unavailable']);
        if (!$id) return false;

        $text=$body."\n\n".Olama_Alerts::link($signal==='security'?'security':'overview');
        $html=$signal==='digest';
        $message=$html?'<div dir="auto" style="max-width:600px;margin:auto;padding:16px;font:16px/1.6 Arial,sans-serif"><h2>Olama · Daily review</h2>'.
            nl2br(esc_html($body)).'<p><a href="'.esc_url(Olama_Alerts::link('overview')).'">Open Performance Monitor</a></p></div>':$text;
        $subject='Olama · '.($event==='Opened'?$severity:$event).' · '.$title;
        $failed=false;
        $failure=static function($error) use (&$failed,$subject) {
            if (($error->get_error_data()['subject'] ?? '')===$subject) $failed=true;
        };
        $alt=static function($mailer) use ($text,$subject) {
            if ($mailer->Subject===$subject) $mailer->AltBody=$text;
        };
        add_action('wp_mail_failed',$failure);
        if ($html) add_action('phpmailer_init',$alt);
        try {
            $ok=wp_mail(explode(',',$row['recipient']),$subject,$message,$html?['Content-Type: text/html; charset=UTF-8']:[]) && !$failed;
        } catch (Throwable $e) {
            $ok=false;
        } finally {
            remove_action('wp_mail_failed',$failure);
            if ($html) remove_action('phpmailer_init',$alt);
        }
        $wpdb->update(self::table(),['status'=>$ok?'Accepted':'Failed'],['id'=>$id]);
        return $ok;
    }

    private static function reason($row,$s,$rule,$flapping) {
        global $wpdb;
        $table=self::table();
        $now=$row['stamp'];
        $event=$row['event'];
        $level=$row['severity'];
        if (!$s['enabled']) return 'Disabled';
        if (Olama_Lock::read('pause',0)>$now) return 'Paused';
        if (!$row['recipient']) return 'No valid recipient';
        if ($event==='Digest' && !$s['digest']) return 'Digest disabled';
        if ($event==='Recovered' && !$s['recovery']) return 'Recovery disabled';
        if ($flapping) return 'Flapping';
        if (!in_array($event,['Test','Digest'],true)) {
            if ($level==='Info' || $rule['mode']==='Dashboard') return 'Dashboard only';
            if (empty($s[$level])) return 'Severity disabled';
            if ($level==='Watch' || $rule['mode']==='Digest') return 'Digest only';
        }
        $recent=$wpdb->get_results($wpdb->prepare("SELECT stamp,`signal`,event,ref,status,severity FROM $table
            WHERE charged=1 AND stamp>%d ORDER BY stamp DESC,id DESC LIMIT 101",$now-86400),ARRAY_A);
        if ($wpdb->last_error || !is_array($recent)) return 'Budget unavailable';
        $critical=$level==='Critical' && $event!=='Recovered';
        $reserve=$critical?0:$s['reserve'];
        if (count($recent)>=$s['daily']-$reserve) return 'Daily limit or reserve';
        $hour=0;
        $failures=0;
        $lastFailure=0;
        $counting=true;
        foreach ($recent as $r) {
            if ($r['stamp']>$now-3600) $hour++;
            if ($r['status']==='Accepted') $counting=false;
            if ($counting && $r['status']==='Failed') {
                $failures++;
                $lastFailure=max($lastFailure,$r['stamp']);
            }
            if ($r['signal']!==$row['signal']) continue;
            $age=$now-$r['stamp'];
            if ($r['ref']===$row['ref'] && $event===$r['event'] && $event!=='Reminder') return 'Duplicate';
            $minutes=max($s['cooldown'],$rule['cooldown']);
            if ($row['signal']==='security' && class_exists('Olama_Security_Installer')) {
                $minutes=max($minutes,ceil(Olama_Security_Installer::settings()['alert_cooldown']/60));
            }
            if ($event==='Reminder') $minutes=max($minutes,$s['reminder']*60);
            if ($age<$minutes*60) return 'Cooldown';
        }
        if ($hour>=$s['hourly']-$reserve) return 'Hourly limit or reserve';
        if ($failures>=$s['breaker'] && $now-$lastFailure<$s['reset']*60) return 'Mail circuit open';
        return '';
    }
}
