<?php
defined('ABSPATH') || exit;

final class Olama_Diagnostics {
    const LIMITS = [
        'burst'=>['Requests / 5 s',40], 'missing'=>['404s / 10 s',15],
        'login'=>['Login requests / source / 15 s',12], 'rpc'=>['XML-RPC / source / 60 s',30],
        'probe'=>['Sensitive paths returning 404 / 15 s',5],
        'slow'=>['Slow saves / 30 s',3], 'save_ms'=>['Slow save ms',1000],
        'exam_ms'=>['Extreme exam ms',3000], 'cpu'=>['CPU % for 15 s',85],
        'ram'=>['RAM %',85], 'db'=>['SQL ms per request',500],
        'sql'=>['Slow query ms',50], 'profile'=>['SQL profiling % (0 disables)',0],
        'sample'=>['Background sample %',10], 'pressure'=>['Under pressure %',1]
    ];

    public static function limits() {
        return get_option('olama_ops_limits',[]) + array_combine(array_keys(self::LIMITS),array_column(self::LIMITS,1));
    }

    public static function save($input) {
        $values=self::limits();
        foreach (self::LIMITS as $key=>$field) {
            if (isset($input[$key]) && is_numeric($input[$key])) {
                $max=in_array($key,['cpu','ram','profile','sample','pressure'],true)?100:1000000;
                $values[$key]=max($key==='profile'?0:1,min($max,(int)$input[$key]));
            }
        }
        update_option('olama_ops_limits',$values,true);
    }

    public static function fields() {
        $limits=self::limits();
        $groups=[
            'Traffic bursts'=>['burst'=>'Requests in 5 s','missing'=>'404s in 10 s','probe'=>'Sensitive path 404s in 15 s',
                'login'=>'Logins per source in 15 s','rpc'=>'XML-RPC per source in 60 s'],
            'Exam performance'=>['slow'=>'Slow saves in 30 s','save_ms'=>'Slow autosave','exam_ms'=>'Extreme exam latency'],
            'Server and database'=>['cpu'=>'CPU sustained for 15 s','ram'=>'Memory usage','db'=>'SQL per request','sql'=>'Slow query'],
            'Sampling'=>['sample'=>'Background traffic','pressure'=>'Under pressure','profile'=>'SQL profiling'],
        ];
        echo '<details class="opm-limits"><summary>Incident thresholds and sampling</summary>';
        foreach ($groups as $title=>$fields) {
            echo '<fieldset><legend>'.esc_html($title).'</legend><div class="opm-fields">';
            foreach ($fields as $k=>$label) {
                $percent=in_array($k,['cpu','ram','profile','sample','pressure'],true);
                $unit=$percent?'%':(in_array($k,['save_ms','exam_ms','db','sql'],true)?'ms':'');
                echo '<label>'.esc_html($label).'<span><input type="number" name="'.esc_attr($k).'" min="'.($k==='profile'?0:1).'" max="'.($percent?100:1000000).'" value="'.(int)$limits[$k].'">';
                echo '<small>'.$unit.'</small></span></label>';
            }
            echo '</div></fieldset>';
        }
        echo '<p>Set SQL profiling to 0 to turn it off. For short diagnostics, use a small sample. Profiling enables in-memory query logging only when <code>SAVEQUERIES</code> is undefined.</p></details>';
    }

    public static function category($uri,$action,$status) {
        $path=strtolower(rawurldecode($uri));
        if (strpos($action,'olama_exam_')===0) return 'Exam';
        if (preg_match('~/xmlrpc\.php(?:/|$)~',$path)) return 'XML-RPC';
        if (preg_match('~/wp-login\.php(?:/|$)~',$path)) return 'Login';
        if ($status==404 && preg_match('~/(?:\.env|\.git/|\.?wp-config\.php|production\.log|phpinfo\.php)~',$path)) return 'Probe';
        return $status==404?'Missing':'Other';
    }

    public static function profile($queries) {
        global $wp_object_cache;
        $p=[];
        foreach (['cache_hits','cache_misses'] as $key) {
            if (isset($wp_object_cache->$key) && is_numeric($wp_object_cache->$key)) $p[$key]=(int)$wp_object_cache->$key;
        }
        if (is_array($queries)) {
            $threshold=self::limits()['sql'];
            $seen=[];
            $p+=['slow'=>0,'duplicates'=>0,'max_ms'=>0,'owners'=>[]];
            foreach (array_slice($queries,0,2000) as $q) {
                $hash=hash('sha256',$q[0]);
                if (isset($seen[$hash])) $p['duplicates']++;
                $seen[$hash]=true;
                $ms=round(1000*$q[1],2);
                $p['max_ms']=max($ms,$p['max_ms']);
                if ($ms>=$threshold) {
                    $p['slow']++;
                    $owner=$q[4]['olama_plugin'] ?? 'Unattributed';
                    $p['owners'][$owner]=($p['owners'][$owner] ?? 0)+1;
                }
            }
            $p['truncated']=count($queries)>2000;
        }
        return $p?wp_json_encode($p):null;
    }

    public static function begin() {
        $limits=self::limits();
        if (!defined('SAVEQUERIES') && $limits['profile'] && wp_rand(1,100)<=$limits['profile']) define('SAVEQUERIES',true);
        if (!defined('SAVEQUERIES') || !SAVEQUERIES) return;
        add_filter('log_query_custom_data',static function($data,$sql,$duration) use ($limits) {
            if ($duration*1000 >= $limits['sql']) {
                $prefix=wp_normalize_path(WP_PLUGIN_DIR).'/';
                foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS,40) as $frame) {
                    $file=wp_normalize_path($frame['file'] ?? '');
                    if (strpos($file,$prefix)===0 && $file!==wp_normalize_path(__FILE__)) {
                        $data['olama_plugin']=sanitize_key(explode('/',substr($file,strlen($prefix)))[0]);
                        break;
                    }
                }
            }
            return $data;
        },10,3);
    }

    // Only evaluate windows ending on fresh observations. Carry the previous 59 seconds across cron boundaries.
    public static function detect($from,$to) {
        global $wpdb;
        $l=self::limits();
        $table=$wpdb->prefix.'olama_performance_logs';
        $rows=$wpdb->get_results($wpdb->prepare("SELECT observed_at t,COUNT(*) burst,SUM(http_status=404) missing,
            SUM(category='Probe') probe,SUM(action_name='olama_exam_autosave' AND elapsed_ms>%d) slow,
            SUM(LEFT(action_name,11)='olama_exam_' AND elapsed_ms>%d) extreme,
            SUM(db_ms>=%d) sql_delay,SUM(write_result IS NOT NULL AND write_result!='ok') failed
            FROM $table WHERE observed_at BETWEEN %d AND %d GROUP BY observed_at ORDER BY observed_at",
            $l['save_ms'],$l['exam_ms'],$l['db'],$from-59,$to-1),ARRAY_A);
        $windows=['burst'=>5,'missing'=>10,'probe'=>15,'slow'=>30,'extreme'=>1,'sql_delay'=>1,'failed'=>1];
        $hits=self::rolling($rows,$windows,$l,$from);
        $groups=$wpdb->get_results($wpdb->prepare("SELECT observed_at t,source_key,SUM(category='Login') login,SUM(category='XML-RPC') rpc
            FROM $table WHERE observed_at BETWEEN %d AND %d AND category IN ('Login','XML-RPC') AND source_key IS NOT NULL
            GROUP BY source_key,observed_at ORDER BY source_key,observed_at LIMIT 10000",$from-59,$to-1),ARRAY_A);
        $sources=[];
        foreach ($groups as $row) $sources[$row['source_key']][]=$row;
        foreach ($sources as $key=>$events) {
            foreach (self::rolling($events,['login'=>15,'rpc'=>60],$l,$from) as $type=>$hit) {
                if ($hit['count']>($hits[$type]['count'] ?? 0)) $hits[$type]=$hit+['source'=>$key];
            }
        }
        return $hits;
    }

    public static function rolling($rows,$windows,$limits,$from) {
        $hits=[];
        foreach ($windows as $key=>$seconds) {
            $left=$sum=0;
            foreach ($rows as $row) {
                $sum+=(int)$row[$key];
                while ($rows[$left]['t']<=$row['t']-$seconds) $sum-=(int)$rows[$left++][$key];
                if (!$row[$key] || $row['t']<$from || $sum<($limits[$key] ?? 1)) continue;
                if ($sum>($hits[$key]['count'] ?? 0)) {
                    $hits[$key]=['count'=>$sum,'seconds'=>$seconds,'time'=>(int)$row['t'],'first'=>$hits[$key]['first'] ?? (int)$row['t']];
                }
            }
        }
        return $hits;
    }

    public static function context($center) {
        global $wpdb;
        return $wpdb->get_results($wpdb->prepare("SELECT observed_at t, COUNT(*) requests,SUM(http_status=404) missing,
            SUM(category='Probe') probes,SUM(category IN ('Login','XML-RPC')) auth_requests,
            SUM(action_name='olama_exam_autosave') saves, MAX(IF(action_name='olama_exam_autosave',elapsed_ms,NULL)) worst_save_ms,
            SUM(query_count) queries,ROUND(SUM(php_cpu_us)/1000) cpu_ms,ROUND(MAX(db_ms)) max_db_ms
            FROM {$wpdb->prefix}olama_performance_logs WHERE observed_at BETWEEN %d AND %d GROUP BY observed_at ORDER BY observed_at",
            $center-60,min(time(),$center+60)),ARRAY_A);
    }
}
