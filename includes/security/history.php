<?php
defined('ABSPATH') || exit;

// Only read via Simple History's permission-aware API. Never persist its raw contexts.
final class Olama_Security_History {
    const USERS = [
        'user_logged_in'=>['Signed in','user_id'],
        'user_login_failed'=>['Failed sign-in','login_id'],
        'user_two_factor_login_failed'=>['Failed second factor','login_id'],
        'user_created'=>['Created account','created_user_id'],
        'user_deleted'=>['Deleted account','deleted_user_id'],
        'user_role_updated'=>['Changed role','edited_user_id'],
        'user_role_added'=>['Added role','edited_user_id'],
        'user_role_removed'=>['Removed role','edited_user_id'],
        'user_password_reseted'=>['Password reset','user_id'],
    ];
    const PLUGINS = [
        'plugin_installed'=>'Installed plugin','plugin_activated'=>'Activated plugin',
        'plugin_deactivated'=>'Deactivated plugin','plugin_deleted'=>'Deleted plugin',
        'plugin_updated'=>'Updated plugin','plugin_reinstalled'=>'Reinstalled plugin',
    ];

    public static function available() {
        return current_user_can('manage_options') && current_user_can(Olama_Security_Admin::capability())
            && class_exists('Simple_History\Log_Query')
            && is_callable(['Simple_History\Helpers','current_user_can_view_history'])
            && \Simple_History\Helpers::current_user_can_view_history();
    }

    private static function numeric($value) {
        return is_scalar($value) && ctype_digit((string)$value) && (int)$value>0 ? (int)$value : null;
    }

    private static function normalize($row,$from,$to,$private) {
        if (!is_object($row) || !is_array($row->context??null)) return null;
        $ctx=$row->context;
        $type=$row->context_message_key??$ctx['_message_key']??'';
        $plugin=($row->logger??'')==='SimplePluginLogger';
        if (!is_string($type) || ($plugin ? !isset(self::PLUGINS[$type]) :
            (($row->logger??'')!=='SimpleUserLogger' || !isset(self::USERS[$type])))) return null;
        $stamp=strtotime(($row->date??'').' UTC');
        if (empty($row->date) || !$stamp || $stamp<$from || $stamp>=$to) return null;
        $entry=['time'=>wp_date('Y-m-d H:i:s',$stamp),'type'=>$type];
        if (!$private) return $entry;
        $entry['record']=self::numeric($row->id??null);
        $entry['actor']=self::numeric($ctx['_user_id']??null);
        if ($plugin) {
            $slug=$ctx['plugin_slug']??$ctx['plugin_upload_name']??'';
            $entry['plugin']=is_string($slug) && preg_match('~^[a-zA-Z0-9._-]{1,120}(?:/[a-zA-Z0-9._-]+\.php)?$~D',$slug)?$slug:null;
            if (!empty($ctx['plugin_upload_name'])) $entry['uploaded']=true;
        } else {
            $entry['target']=self::numeric($ctx[self::USERS[$type][1]]??null);
            $role=$ctx['new_role']??$ctx['created_user_role']??$ctx['roles']??'';
            if (is_string($role) && in_array('administrator',array_map('trim',explode(',',$role)),true)) $entry['role']='administrator';
        }
        return $entry;
    }

    public static function read($from,$to,$private=false,$page=1) {
        $out=['status'=>'unavailable','events'=>[],'more'=>false,'from'=>$from,'until_exclusive'=>$to];
        try {
            if (!self::available()) return $out;
            $messages=[];
            foreach (self::USERS as $key=>$value) $messages[]='SimpleUserLogger:'.$key;
            foreach (self::PLUGINS as $key=>$value) $messages[]='SimplePluginLogger:'.$key;
            $query=new \Simple_History\Log_Query();
            $batch=$query->query(['date_from'=>$from,'date_to'=>$to-1,'messages'=>$messages,
                'ungrouped'=>true,'posts_per_page'=>100,'paged'=>$page]);
            if (!is_array($batch) || !is_array($batch['log_rows']??null)) return $out;
            $events=[];
            foreach ($batch['log_rows'] as $row) {
                $entry=self::normalize($row,$from,$to,$private);
                if ($entry) $events[]=$entry;
            }
            $out['events']=$events;
            $out['more']=($batch['pages_count']??1)>$page;
            $out['status']='connected';
        } catch (Throwable $error) {
            // An absent or incompatible optional plugin cannot block the security report.
            $out['status']='query_failed';
        }
        return $out;
    }

    public static function url($date,$page=1) {
        return add_query_arg(['page'=>'olama-security-monitor','tab'=>'findings','history_at'=>$date,'history_page'=>$page],admin_url('admin.php')).'#os-history';
    }

    public static function render() {
        if (!current_user_can('manage_options')) return;
        $value=isset($_GET['history_at']) && is_string($_GET['history_at'])?sanitize_text_field(wp_unslash($_GET['history_at'])):wp_date('Y-m-d\TH:i');
        $center=DateTimeImmutable::createFromFormat('!Y-m-d\TH:i',$value,wp_timezone());
        echo '<section id="os-history" class="olama-security-panel"><h2>Simple History</h2>';
        if (!$center || $center->format('Y-m-d\TH:i')!==$value) {
            echo '<p>Invalid local time. <a href="'.esc_url(self::url(wp_date('Y-m-d\TH:i'))).'">Reset time</a></p></section>';
            return;
        }
        $time=$center->getTimestamp();
        $page=max(1,min(1000,absint($_GET['history_page']??1)));
        $result=self::read($time-1800,$time+1800,true,$page);
        if ($result['status']!=='connected') {
            echo '<p>History unavailable. Check Simple History activation, compatibility and viewing permissions. Monitor findings remain available.</p></section>';
            return;
        }
        echo '<form method="get" action="'.esc_url(admin_url('admin.php')).'#os-history">
            <input type="hidden" name="page" value="olama-security-monitor"><input type="hidden" name="tab" value="findings">
            <label>Center time ('.esc_html(wp_timezone_string()).') <input type="datetime-local" name="history_at" value="'.esc_attr($value).'"></label>
            <button class="button">Review surrounding hour</button></form>
            <p>30 minutes either side · newest first · recorded actor IDs identify accounts, not individuals. Events are read live and do not raise duplicate alerts.</p>';
        if (!$result['events']) echo '<p>No matching retained events in this view. Check the time and log retention.</p>';
        foreach ($result['events'] as $event) {
            $label=self::PLUGINS[$event['type']]??self::USERS[$event['type']][0];
            $target=$event['plugin']??(isset($event['target'])?'User #'.$event['target']:'');
            if (isset($event['role'])) $target.=' · Administrator';
            if (!empty($event['uploaded'])) $target.=' · ZIP upload';
            echo '<div class="os-signal"><time>'.esc_html($event['time']).'</time><span>'.esc_html($label.' · '.$target).'</span><strong>'.
                esc_html($event['actor']?'Actor #'.$event['actor']:'Actor unknown').'</strong></div>';
        }
        if ($page>1) echo '<a class="button" href="'.esc_url(self::url($value,$page-1)).'">Newer</a> ';
        if ($result['more'] && $page<1000) echo '<a class="button" href="'.esc_url(self::url($value,$page+1)).'">Older</a>';
        echo '</section>';
    }
}
