<?php
defined('ABSPATH') || exit;

final class Olama_Security_Intelligence {
    const LABELS = [
        'auth_failed'=>'Failed privileged sign-in',
        'auth_success'=>'Successful privileged sign-in',
        'plugin_install'=>'Plugin installed',
        'plugin_filesystem_added'=>'Unapproved plugin entry',
        'plugin_activated'=>'Plugin activated',
        'privileged_user_added'=>'New privileged account',
        'critical_file_integrity'=>'Critical MU plugin finding',
        'visibility_gap'=>'Privileged account missing from user query',
        'credential_change'=>'Privileged password changed',
        'user_deleted'=>'Account deleted',
        'artifact_return'=>'Previously absent item returned',
    ];

    public static function init() {
        add_action('wp_login_failed',[self::class,'failed']);
        add_action('wp_login',[self::class,'login'],10,2);
        add_action('two_factor_user_authenticated',[self::class,'verified_login']);
        add_action('after_password_reset',[self::class,'changed']);
        add_action('profile_update',static function($id,$before){
            $after=get_userdata($id);
            if ($after && $before->user_pass!==$after->user_pass) self::changed($after);
        },10,2);
        add_action('upgrader_process_complete',[self::class,'install'],10,2);
        add_action('olama_security_scan_completed',[self::class,'audit']);
        add_action('olama_new_security_signal',static function($type){
            if (in_array($type,['plugin_install','plugin_filesystem_added','privileged_user_added','critical_file_integrity','visibility_gap'],true)) {
                if (!has_action('shutdown',[self::class,'correlate'])) add_action('shutdown',[self::class,'correlate']);
            }
        });
        add_action('admin_post_olama_security_forensics',[self::class,'download']);
    }

    private static function signal($type,$key,$severity='INFO',$identity='',$extra=[]) {
        return Olama_Security_Events::record($extra+[
            'category'=>'intelligence','event_type'=>$type,'object_key'=>(string)$key,
            'object_type'=>'user','title'=>self::LABELS[$type] ?? 'Investigation required',
            'identity'=>$identity,'severity'=>$severity,
        ]);
    }

    public static function failed($login) {
        $user=get_user_by('login',$login);
        if (!$user && is_email($login)) $user=get_user_by('email',$login);
        if (!$user || !Olama_Security_User_Monitor::is_privileged($user)) return;
        // One row per account and minute. Never store submitted credentials or unknown usernames.
        $id=self::signal('auth_failed',$user->ID,'INFO',(string)floor(time()/60));
        $row=Olama_Security_Events::get($id);
        if ($row && (int)$row['occurrence_count']===5) self::signal('auth_burst',$user->ID,'HIGH','',[
            'title'=>'Five failed privileged sign-ins in one minute']);
    }

    public static function login($name,$user) {
        // Two-Factor fires wp_login before challenging and suppresses cookies.
        if (has_filter('send_auth_cookies','__return_false') !== false &&
            is_callable(['Two_Factor_Core','is_user_using_two_factor']) &&
            Two_Factor_Core::is_user_using_two_factor($user)) return;
        self::verified_login($user);
    }

    public static function verified_login($user) {
        if (!Olama_Security_User_Monitor::is_privileged($user)) return;
        self::signal('auth_success',$user->ID,'INFO',wp_generate_uuid4(),['actor_user_id'=>$user->ID]);
        global $wpdb;
        $n=$wpdb->get_var($wpdb->prepare("SELECT SUM(occurrence_count) FROM {$wpdb->prefix}olama_security_events
            WHERE event_type='auth_failed' AND object_key=%s AND last_seen >= %s",$user->ID,wp_date('Y-m-d H:i:s',time()-600)));
        if ($n>=5) self::signal('auth_sequence',$user->ID,'HIGH','',[
            'title'=>'Privileged sign-in after repeated failures','evidence'=>['failures'=>(int)$n]]);
    }

    public static function changed($user) {
        if (Olama_Security_User_Monitor::is_privileged($user)) self::signal('credential_change',$user->ID,'INFO',wp_generate_uuid4());
    }

    public static function install($upgrader,$options) {
        if (($options['action']??'')!=='install' || ($options['type']??'')!=='plugin') return;
        $key=is_callable([$upgrader,'plugin_info'])?$upgrader->plugin_info():false;
        self::signal('plugin_install',$key?:'unknown','INFO',wp_generate_uuid4(),[
            'object_type'=>'plugin','evidence'=>['source'=>isset($_FILES['pluginzip'])?'ZIP upload':'Unverified']]);
    }

    // Retrospective analysis uses first detections. Repeated checks never move the start time.
    public static function timeline($from,$to) {
        global $wpdb;
        $types=implode("','",array_keys(self::LABELS));
        $rows=$wpdb->get_results($wpdb->prepare("SELECT id,event_type,object_key,actor_user_id,first_seen,last_seen,
            severity,status,occurrence_count,new_hash FROM {$wpdb->prefix}olama_security_events
            WHERE event_type IN ('$types') AND first_seen >= %s AND first_seen < %s
            AND (event_type <> 'critical_file_integrity' OR (object_key LIKE 'mu-plugins/%%' AND severity='CRITICAL'))
            ORDER BY first_seen DESC,id DESC LIMIT 2001",wp_date('Y-m-d H:i:s',$from),wp_date('Y-m-d H:i:s',$to)),ARRAY_A);
        return array_reverse($rows?:[]);
    }

    public static function clusters($rows) {
        $out=[]; $window=[]; $end=0;
        foreach ($rows as $row) {
            $t=(new DateTimeImmutable($row['first_seen'],wp_timezone()))->getTimestamp();
            $kind=$row['event_type'];
            if ($out && $t<=$end) {
                $out[count($out)-1][]=$row;
                continue;
            }
            while ($window && $window[0][0]<$t-600) array_shift($window);
            $window[]=[$t,$row];
            if (!in_array($kind,['plugin_filesystem_added','plugin_install','privileged_user_added','critical_file_integrity','visibility_gap'],true)) continue;
            $events=array_column($window,1);
            $types=array_column($events,'event_type');
            $plugin=array_intersect(['plugin_filesystem_added','plugin_install'],$types);
            $access=array_intersect(['privileged_user_added','visibility_gap'],$types);
            $sameActor=false;
            $signedIn=[];
            foreach ($events as $e) {
                if ($e['event_type']==='auth_success') $signedIn[$e['object_key']]=true;
                if ($e['event_type']==='plugin_install' && !empty($signedIn[$e['actor_user_id']])) $sameActor=true;
            }
            $mu=in_array('critical_file_integrity',$types,true);
            if (!$sameActor && !(($access && ($plugin || $mu)) || ($mu && $plugin))) continue;
            $out[]=$events;
            $end=$t+600;
            $window=[];
        }
        return $out;
    }

    public static function correlate() {
        global $wpdb;
        $events=self::timeline(time()-90*DAY_IN_SECONDS,time()+1);
        if (count($events)>2000) array_shift($events);
        foreach (self::clusters($events) as $group) {
            $signals=array_filter($group,static function($r){
                return in_array($r['event_type'],['plugin_install','plugin_filesystem_added','privileged_user_added','critical_file_integrity','visibility_gap'],true);
            });
            $anchor=reset($signals);
            $key='review-'.$anchor['id'];
            $ids=array_map('intval',array_column($group,'id'));
            $previous=$wpdb->get_row($wpdb->prepare("SELECT id,evidence,status FROM {$wpdb->prefix}olama_security_events
                WHERE event_type='security_cluster' AND object_key=%s",$key),ARRAY_A);
            // Preserve the trigger even if a burst fills the timeline.
            $linked=array_unique(array_merge(array_slice(array_column($signals,'id'),0,12),array_reverse($ids)));
            $linked=array_map('intval',array_slice($linked,0,40));
            sort($linked);
            $evidence=['start'=>$anchor['first_seen'],'events'=>$linked,'total'=>count($ids)];
            if ($previous) {
                if ($previous['status']==='OPEN' || $previous['status']==='ACKNOWLEDGED') {
                    $json=wp_json_encode($evidence);
                    if ($previous['evidence']!==$json && (int)(json_decode($previous['evidence'],true)['total']??0)<=count($ids)) $wpdb->update($wpdb->prefix.'olama_security_events',['evidence'=>$json],['id'=>$previous['id']]);
                }
                continue;
            }
            if (!array_intersect(['OPEN','ACKNOWLEDGED'],array_column($signals,'status'))) continue;
            self::signal('security_cluster',$key,'CRITICAL','',[
                'object_type'=>'incident','title'=>'Possible coordinated compromise',
                'description'=>'Multiple changes within ten minutes. Preserve logs and verify who authorized each change.',
                'actor_user_id'=>0,'evidence'=>$evidence]);
        }
    }

    public static function access() {
        global $wpdb;
        // Keep explicit administrator grants in scope even if a capability filter masks them.
        $raw=$wpdb->get_col($wpdb->prepare("SELECT user_id FROM {$wpdb->usermeta} WHERE meta_key=%s AND meta_value LIKE %s",
            $wpdb->prefix.'capabilities','%"administrator";b:1;%'));
        $ids=array_unique(array_merge(Olama_Security_User_Monitor::privileged_user_ids(),array_map('intval',$raw?:[])));
        if (!$ids) return [];
        $visible=array_map('intval',get_users(['include'=>$ids,'fields'=>'ID','number'=>-1,'count_total'=>false]));
        $results=[];
        $statsById=$wpdb->get_results($wpdb->prepare("SELECT object_key,MAX(IF(event_type='auth_success',last_seen,NULL)) AS login_seen,
            MAX(IF(event_type='credential_change',last_seen,NULL)) AS change_seen,
            SUM(IF(event_type='auth_failed',occurrence_count,0)) AS failures
            FROM {$wpdb->prefix}olama_security_events WHERE event_type IN ('auth_success','auth_failed','credential_change')
            AND last_seen >= %s GROUP BY object_key",wp_date('Y-m-d H:i:s',time()-30*DAY_IN_SECONDS)),ARRAY_A);
        $statsById=array_column($statsById?:[],null,'object_key');
        foreach ($ids as $id) {
            $user=get_userdata($id);
            if (!$user) continue;
            $factor='Unknown';
            if (is_callable(['Two_Factor_Core','get_enabled_providers_for_user'])) {
                $factor=Two_Factor_Core::get_enabled_providers_for_user($user)?'Enrolled':'No provider enabled';
            }
            $stats=$statsById[$id]??['failures'=>0];
            $results[]=['id'=>$id,'visible'=>in_array($id,$visible,true),'factor'=>$factor,
                'sessions'=>count(WP_Session_Tokens::get_instance($id)->get_all()),
                'application_credentials'=>count((array)get_user_meta($id,'_application_passwords',true))]+(array)$stats;
        }
        return $results;
    }

    public static function audit() {
        foreach (self::access() as $account) {
            if ($account['factor']==='No provider enabled') self::signal('factor_missing',$account['id'],'HIGH','',[
                'title'=>'No enabled Two-Factor provider for privileged account']);
            if (!$account['visible']) self::signal('visibility_gap',$account['id'],'CRITICAL');
        }
        self::correlate();
        self::recheck();
    }


    public static function state($row) {
        $key=$row['object_key'];
        switch ($row['event_type']) {
            case 'privileged_user_added':
            case 'visibility_gap':
                $user=get_userdata((int)$key);
                return !$user?'Account unavailable':(Olama_Security_User_Monitor::is_privileged($user)?'Privileged':'Privilege absent');
            case 'plugin_filesystem_added':
                $root=WP_PLUGIN_DIR;
                break;
            case 'critical_file_integrity':
                if (strpos($key,'mu-plugins/')!==0) return '';
                $root=WPMU_PLUGIN_DIR;
                $key=substr($key,11);
                break;
            default: return '';
        }
        if (!$key || basename($key)!==$key || !is_readable($root) || !is_dir($root)) return 'Unverified';
        $path=$root.'/'.$key;
        return is_link($path)?'Link requires review':(file_exists($path)?'Present':'Absent');
    }

    public static function recheck() {
        global $wpdb;
        $table=$wpdb->prefix.'olama_security_events';
        $rows=$wpdb->get_results("SELECT id,event_type,object_key FROM $table
            WHERE event_type IN ('privileged_user_added','plugin_filesystem_added')
            OR (event_type='critical_file_integrity' AND object_key LIKE 'mu-plugins/%')
            ORDER BY last_seen DESC LIMIT 250",ARRAY_A);
        if ($wpdb->last_error) return;
        $prior=get_option('olama_security_recovery',[]);
        $next=[];
        foreach ($rows as $row) {
            $id=$row['id'];
            $current=self::state($row);
            $previous=$prior[$id]??'';
            if (in_array($previous,['Absent','Privilege absent','Account unavailable'],true) &&
                in_array($current,['Present','Privileged','Link requires review'],true)) {
                self::signal('artifact_return',$row['object_key'],'CRITICAL',wp_generate_uuid4(),[
                    'object_type'=>'finding','evidence'=>['original_event'=>$id,'before'=>$previous,'now'=>$current]]);
            }
            $next[$id]=$current==='Unverified'?$previous:$current;
        }
        if ($next!==$prior && !$wpdb->last_error) update_option('olama_security_recovery',$next,false);
    }

    public static function report($from,$to,$private=false) {
        global $wpdb;
        if (!current_user_can(Olama_Security_Admin::capability()) || ($private && !current_user_can('manage_options'))) return null;
        $rows=self::timeline($from,$to);
        $cut=count($rows)>2000;
        if ($cut) array_shift($rows);
        $accounts=self::access();
        $cases=$wpdb->get_results("SELECT id,status,evidence FROM {$wpdb->prefix}olama_security_events
            WHERE event_type='security_cluster' ORDER BY id DESC LIMIT 100",ARRAY_A);
        $links=[]; $incidents=[];
        foreach ($cases as $case) {
            $data=json_decode($case['evidence'],true);
            $number=count($incidents)+1;
            $incidents[]=['case'=>$number,'status'=>$case['status'],'first_signal'=>$data['start']??null,
                'signals'=>$data['total']??0,'action'=>Olama_Security_Guidance::STEPS['incident'][1]];
            foreach ($data['events']??[] as $id) $links[$id]=$number;
        }
        $timeline=[];
        foreach ($rows as $row) {
            $item=['time'=>$row['first_seen'],'type'=>$row['event_type'],'case'=>$links[$row['id']]??null,
                'observations'=>(int)$row['occurrence_count'],'status'=>$row['status'],'now'=>self::state($row)];
            if ($private) $item+=['event_id'=>$row['id'],'actor'=>$row['actor_user_id'],'object'=>$row['object_key'],'sha256'=>$row['new_hash']];
            $timeline[]=$item;
        }
        $out=['timezone'=>wp_timezone_string(),'from'=>$from,'until_exclusive'=>$to,'timeline'=>$timeline,
            'timeline_truncated'=>$cut,'latest_incidents_all_dates'=>$incidents,'incident_limit'=>100,
            'access_now'=>['privileged'=>count($accounts),'visibility_gaps'=>count(array_filter($accounts,static function($a){return !$a['visible'];})),
                'two_factor'=>array_count_values(array_column($accounts,'factor'))]];
        $out['simple_history']=Olama_Security_History::read($from,$to,$private);
        if ($private) $out['accounts']=$accounts;
        return $out;
    }

    public static function download() {
        if (!current_user_can('manage_options') || !current_user_can(Olama_Security_Admin::capability())) wp_die('Forbidden','',['response'=>403]);
        check_admin_referer('olama_security_forensics');
        $now=time();
        $data=self::report($now-90*DAY_IN_SECONDS,$now+1,true);
        nocache_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename=olama-security-private-'.gmdate('Ymd-His').'.json');
        echo wp_json_encode($data,JSON_PRETTY_PRINT|JSON_INVALID_UTF8_SUBSTITUTE);
        exit;
    }

    public static function panel($full=false) {
        global $wpdb;
        $table=$wpdb->prefix.'olama_security_events';
        $cases=$wpdb->get_results("SELECT id,status,evidence FROM $table WHERE event_type='security_cluster'
            AND status IN ('OPEN','ACKNOWLEDGED') ORDER BY id DESC LIMIT ".($full?10:1),ARRAY_A);
        $access=admin_url('admin.php?page=olama-security-monitor&tab=access');
        foreach ($cases as $case) {
            $data=json_decode($case['evidence'],true);
            $ids=array_filter(array_map('absint',(array)($data['events']??[])));
            if (!$ids) continue;
            $events=$wpdb->get_results("SELECT id,event_type,object_key,first_seen FROM $table WHERE id IN (".implode(',',$ids).") ORDER BY first_seen,id",ARRAY_A);
            echo '<section class="os-case"><b>CRITICAL · '.esc_html($case['status']).' · INCIDENT #'.(int)$case['id'].'</b>
                <h2>Possible coordinated compromise</h2>
                <p>Multiple security changes within ten minutes. Timing alone cannot identify the operator.</p>
                <ol><li>Restrict access and preserve logs and a snapshot.</li><li>Verify the deployment and <a href="'.esc_url($access).'">review privileged access</a>. Isolate unauthorized changes.</li><li>Revoke sessions, rotate exposed credentials and verify trusted files before closing.</li></ol>';
            echo '<details '.($full?'open':'').'><summary>Timeline · '.esc_html($data['start']??'').' · '.count($events).' of '.(int)($data['total']??0).' signals</summary>';
            foreach ($events as $row) {
                echo '<div class="os-signal"><time>'.esc_html($row['first_seen']).'</time><span>'.esc_html(self::LABELS[$row['event_type']]??'Event').' <code>'.esc_html($row['object_key']).'</code></span><strong>'.esc_html(self::state($row)).'</strong></div>';
            }
            echo '</details><p>Current checks describe individual items. Confirm recovery independently.</p>';
            if (!empty($data['start']) && current_user_can('manage_options')) {
                $date=str_replace(' ','T',substr($data['start'],0,16));
                echo '<a class="button" href="'.esc_url(Olama_Security_History::url($date)).'">Review this hour in Simple History</a>';
            }
            echo '</section>';
        }
        if ($full) Olama_Security_History::render();
        if (!$full) {
            $accounts=self::access();
            $unknown=count(array_filter($accounts,static function($a){return $a['factor']!=='Enrolled';}));
            echo '<section class="olama-security-panel os-tools"><a href="'.esc_url($access).'">Review privileged accounts ('.count($accounts).') · 2FA unconfirmed for '.$unknown.'</a>';
            if (current_user_can('manage_options')) {
                $url=wp_nonce_url(admin_url('admin-post.php?action=olama_security_forensics'),'olama_security_forensics');
                echo '<a class="button" href="'.esc_url($url).'">Private security JSON · 90 days</a>';
            }
            echo '</section>';
        }
    }

    public static function access_page() {
        echo '<section class="olama-security-panel"><h2>Privileged access</h2><p>Compare accounts with your authorized staff list. Verify unexpected privileges and missing accounts independently. Enable two-factor authentication and store recovery codes securely.</p>
            <p>Sign-ins and password changes cover the last 30 days of observed activity. Unknown means the Two-Factor provider could not be checked. Enrollment does not prove enforcement.</p>
            <div style="overflow:auto"><table class="widefat striped"><thead><tr>';
        foreach (['Account','User query','2FA','Last login','Failures','Sessions','App passwords','Password change'] as $label) echo '<th>'.esc_html($label).'</th>';
        echo '</tr></thead><tbody>';
        foreach (self::access() as $a) {
            $id=$a['id'];
            echo '<tr><td>'.esc_html(get_userdata($id)->user_login).' #'.(int)$id.'</td>';
            foreach ([$a['visible']?'Visible':'Missing · investigate',$a['factor'],$a['login_seen']??'Unknown',(int)$a['failures'],$a['sessions'],$a['application_credentials'],$a['change_seen']??'Unknown'] as $v) echo '<td>'.esc_html($v).'</td>';
            echo '</tr>';
        }
        echo '</tbody></table></div><p>Visibility compares privileged database candidates with a WordPress user query. Admin-only filters may differ.</p></section>';
    }
}

