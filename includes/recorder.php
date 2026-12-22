<?php
defined('ABSPATH') || exit;

/** Connection-owned mutexes release on disconnect, including a killed cron worker. */
final class Olama_Lock {
    private static $held=[];
    public static function name($key) {
        global $wpdb;
        return 'opm_'.md5(DB_NAME.'|'.$wpdb->prefix.'|'.$key);
    }
    public static function run($key,$callback,$wait=0) {
        global $wpdb;
        $name=self::name($key);
        if (isset(self::$held[$name]) || 1!=$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,%d)',$name,$wait))) return false;
        self::$held[$name]=true;
        try { return $callback(); }
        finally {
            unset(self::$held[$name]);
            $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$name));
        }
    }
    public static function owner($key) {
        global $wpdb;
        return $wpdb->get_var($wpdb->prepare('SELECT IS_USED_LOCK(%s)',self::name($key)));
    }
    public static function owns($key) {
        global $wpdb;
        return (bool)$wpdb->get_var($wpdb->prepare('SELECT IS_USED_LOCK(%s)=CONNECTION_ID()',self::name($key)));
    }
    // WordPress may have primed an earlier value before this worker acquired the mutex.
    public static function read($key,$default=[]) {
        global $wpdb;
        $value=$wpdb->get_var($wpdb->prepare("SELECT option_value FROM $wpdb->options WHERE option_name=%s",'olama_ops_'.$key));
        return $value===null?$default:maybe_unserialize($value);
    }
}

final class Olama_Recorder_Error extends RuntimeException {}

final class Olama_Recorder {
    const INTERVAL=60;
    const LATE=150;

    public static function ensure($audit=false) {
        $job=Olama_Operations::JOB;
        if (wp_next_scheduled($job)) {
            if (!$audit) return;
            $count=0;
            foreach (_get_cron_array() as $jobs) $count+=count($jobs[$job] ?? []);
            $next=wp_get_scheduled_event($job);
            if ($count===1 && $next && $next->schedule==='olama_minute' && $next->interval===self::INTERVAL) return;
        }
        Olama_Lock::run('schedule',static function() use ($job) {
            // Only refresh cron state on a repair path, never on a normal tick.
            wp_cache_delete('alloptions','options');
            wp_cache_delete('cron','options');
            $found=false;
            foreach (_get_cron_array() as $ts=>$jobs) {
                foreach ($jobs[$job] ?? [] as $event) {
                    if (!$found && !$event['args'] && $event['schedule']==='olama_minute' && ($event['interval'] ?? 0)===self::INTERVAL) {
                        $found=true;
                    } else wp_unschedule_event($ts,$job,$event['args']);
                }
            }
            if (!$found) wp_schedule_event(time()+self::INTERVAL,'olama_minute',$job);
        });
    }

    public static function diagnostics() {
        $d=get_option('olama_ops_runtime',[]);
        $success=$d['success'] ?? 0;
        $next=wp_next_scheduled(Olama_Operations::JOB);
        $regular=(int)get_option('olama_ops_regular',0);
        $owner=Olama_Lock::owner('tick');
        $lock=$owner?'Running':'Free';
        if ($owner && !empty($d['running']) && time()-$d['attempt']>self::LATE) $lock='Long-running worker';
        if (!$owner && !empty($d['running'])) $lock='Worker interrupted';
        $format=static function($t){return $t?wp_date('Y-m-d H:i:s T',$t):'—';};
        return [
            'Last attempt'=>$format($d['attempt'] ?? 0),'Last success'=>$format($success),
            'Next scheduled'=>$format($next),'Interval'=>self::INTERVAL.' s',
            'Last regular collection'=>$format($regular),
            'Overdue by'=>!get_option('olama_ops_record') && !Olama_Performance_Monitor_Logger::is_currently_enabled()?'Idle':
                ($regular?max(0,time()-$regular-self::INTERVAL).' s':'Unknown'),
            'Previous regular gap'=>($d['gap'] ?? 0).' s','Late regular runs'=>($d['late'] ?? 0),
            'Last late run'=>$format($d['last_late'] ?? 0),'Duration'=>($d['ms'] ?? 0).' ms',
            'Consecutive failures'=>$d['failures'] ?? 0,'Last error'=>$d['error'] ?? '—',
            'Lock'=>$lock,
            'Scheduler'=>'WP-Cron · '.(defined('DISABLE_WP_CRON') && DISABLE_WP_CRON?'automatic spawning disabled':(defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON?'alternate spawning':'traffic spawning enabled')),
            'Last trigger'=>$d['source'] ?? 'Unknown'
        ];
    }

    public static function run($collect) {
        return Olama_Lock::run('tick',static function() use ($collect) {
            $start=microtime(true);
            $now=(int)$start;
            $d=Olama_Lock::read('runtime');
            $urgent=current_filter()==='olama_ops_urgent';
            if (($d['attempt'] ?? 0)>=$now && ($urgent || empty($d['urgent']))) return;
            $d['urgent']=$urgent;
            if (!empty($d['running'])) {
                $d['failures']=1+($d['failures'] ?? 0);
                $d['error']='Previous worker stopped before completion';
            }
            $d['running']=true;
            $d['attempt']=$now;
            $d['source']=PHP_SAPI.($urgent?' · expedited':' · regular');
            if (!$urgent) {
                $d['gap']=$now-($d['regular_attempt'] ?? $now);
                $d['regular_attempt']=$now;
                if ($d['gap']>self::LATE) {
                    $d['late']=1+($d['late'] ?? 0);
                    $d['last_late']=$now;
                }
            }
            update_option('olama_ops_runtime',$d,false);
            try {
                $collect($now,$urgent);
                if (!Olama_Lock::owns('tick')) return;
                $d['success']=$now;
                $d['failures']=0;
            } catch (Throwable $e) {
                $d['failures']=1+($d['failures'] ?? 0);
                $d['error']=gmdate('c').' '.($e instanceof Olama_Recorder_Error?$e->getMessage():get_class($e)).' at '.basename($e->getFile()).':'.$e->getLine();
            } finally {
                if (Olama_Lock::owns('tick')) {
                    $d['running']=false;
                    $d['ms']=round((microtime(true)-$start)*1000);
                    update_option('olama_ops_runtime',$d,false);
                }
            }
        });
    }
}
