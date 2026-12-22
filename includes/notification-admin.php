<?php
defined('ABSPATH') || exit;

final class Olama_Notification_Admin {
    const NUMBERS=[
        'hourly'=>['Emails per rolling hour',1,50],'daily'=>['Emails per rolling day',1,100],
        'reserve'=>['Slots reserved for critical alerts in each limit',0,10],
        'cooldown'=>['Minimum cooldown (minutes)',1,1440],'reminder'=>['Reminder interval (hours)',6,168],
        'flaps'=>['Transitions to flag flapping',3,20],'window'=>['Flapping window (minutes)',5,1440],
        'breaker'=>['Failures before pausing mail',1,10],'reset'=>['Failure pause (minutes)',5,1440],
        'retention'=>['Transport history retention (days)',2,90]
    ];
    const TOGGLES=['enabled'=>'Enable monitoring emails','High'=>'High','Critical'=>'Critical',
        'Watch'=>'Medium (Watch) · digest only','recovery'=>'Recovery emails','digest'=>'Daily digest','empty'=>'Include empty digests'];
    const MODES=['Immediate','Digest','Dashboard'];
    const LEVELS=['Automatic','Critical','High','Watch','Info'];

    public static function handle($post) {
        if (!current_user_can('manage_options')) return 'denied';
        $action=$post['command'] ?? '';
        $pause=['1'=>3600,'6'=>21600,'24'=>86400,'off'=>PHP_INT_MAX,'resume'=>0];
        if (is_string($action) && isset($pause[$action])) {
            update_option('olama_ops_pause',$action==='off'?PHP_INT_MAX:($action==='resume'?0:time()+$pause[$action]),false);
            return 'changed';
        }
        if ($action==='test') {
            return Olama_Notifications::submit('test','High','Test','test-'.time(),'Test message','Your monitor test reached the mail transport.')?'accepted':'check';
        }
        if ($action==='defaults') {
            update_option('olama_ops_policy',Olama_Notifications::DEFAULTS,false);
            update_option('olama_ops_hour','18:00',false);
            delete_option('olama_ops_pause');
            return 'changed';
        }
        if ($action!=='save') return 'invalid';
        $s=Olama_Notifications::DEFAULTS;
        foreach (self::TOGGLES as $key=>$label) $s[$key]=isset($post[$key])?1:0;
        $hour=$post['hour'] ?? '';
        if (!is_string($hour) || !preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/D',$hour) || !is_string($post['recipients'] ?? null)) return 'invalid';
        $to=array_unique(preg_split('/[,\s]+/',trim($post['recipients']),-1,PREG_SPLIT_NO_EMPTY));
        if (count($to)>5) return 'invalid';
        foreach ($to as $addr) if (!is_email($addr)) return 'invalid';
        $s['recipients']=implode(',',array_map('sanitize_email',$to));
        foreach (self::NUMBERS as $key=>[$label,$min,$max]) {
            $n=filter_var($post[$key] ?? null,FILTER_VALIDATE_INT);
            if ($n===false || $n<$min || $n>$max) return 'invalid';
            $s[$key]=$n;
        }
        if ($s['reserve']>=min($s['daily'],$s['hourly'])) return 'invalid';
        foreach (Olama_Notifications::SIGNALS as $id=>$label) {
            $r=$post['rules'][$id] ?? [];
            $mode=$r['mode'] ?? '';
            $severity=$r['severity'] ?? '';
            if (!in_array($mode,self::MODES,true) || !in_array($severity,self::LEVELS,true)) return 'invalid';
            $rule=compact('mode','severity');
            foreach (['confirm'=>[1,20],'recover'=>[1,1440],'cooldown'=>[0,1440]] as $key=>[$min,$max]) {
                $n=filter_var($r[$key] ?? null,FILTER_VALIDATE_INT);
                if ($n===false || $n<$min || $n>$max) return 'invalid';
                $rule[$key]=$n;
            }
            $s['rules'][$id]=$rule;
        }
        update_option('olama_ops_policy',$s,false);
        update_option('olama_ops_hour',$hour,false);
        return 'changed';
    }

    private static function select($name,$values,$current) {
        echo '<select aria-label="'.esc_attr($name).'" name="'.esc_attr($name).'">';
        foreach ($values as $v) echo '<option '.selected($v,$current,false).'>'.esc_html($v).'</option>';
        echo '</select>';
    }
    private static function form() {
        Olama_Overview::form('notifications');
    }
    public static function render() {
        global $wpdb;
        if (!current_user_can('manage_options')) { echo '<p>Administrator access required.</p>'; return; }
        if (!get_option('olama_ops_mail_schema')) {
            echo '<p>Notification storage unavailable. Mail remains disabled. Check database permissions.</p>';
            return;
        }
        $s=Olama_Notifications::settings();
        $stats=Olama_Notifications::stats();
        $alerts=get_option('olama_ops_alerts',[]);
        $active=array_filter($alerts,static function($a){return in_array($a['state'],['Active','Acknowledged','Recovering'],true);});
        $flaps=[];
        foreach (get_option('olama_ops_transitions',[]) as $id=>$changes) {
            $recent=array_filter($changes,static function($t) use ($s){return $t>time()-60*$s['window'];});
            if (count($recent)>=$s['flaps']) $flaps[]=Olama_Notifications::SIGNALS[$id] ?? $id;
        }
        $pause=get_option('olama_ops_pause',0);
        $status=!$s['enabled']?'Disabled':($pause>time()?($pause==PHP_INT_MAX?'Paused indefinitely':'Paused until '.wp_date('M j H:i',$pause)):'Enabled');
        $transport=$wpdb->get_var('SELECT status FROM '.Olama_Notifications::table().' WHERE charged=1 ORDER BY stamp DESC,id DESC LIMIT 1');
        $messages=['accepted'=>'Test accepted by the mail transport.','check'=>'Test failed or suppressed. Review history below.',
            'invalid'=>'Settings unchanged. Check addresses, field ranges and reserved slots.','changed'=>'Notification settings updated.'];
        echo '<div class="opm"><section><h2>Notifications</h2>';
        $result=is_string($_GET['result'] ?? null)?sanitize_key(wp_unslash($_GET['result'])):'';
        if (isset($messages[$result])) echo '<p role="status">'.esc_html($messages[$result]).'</p>';
        Olama_Overview::table(['Monitoring','Status'],[
            ['Email',$status],['Local recording',get_option('olama_ops_record')?'Background enabled':'Capture only'],
            ['Submissions · hour / 24 hours',(int)$stats['hourly'].' / '.(int)$stats['daily']],
            ['Remaining · hour / 24 hours',max(0,$s['hourly']-$stats['hourly']).' / '.max(0,$s['daily']-$stats['daily'])],
            ['Suppressed · 24 hours',(int)$stats['suppressed']],['Active incidents',count($active)],
            ['Last submission',$stats['latest']?wp_date('M j H:i:s',$stats['latest']):'—'],
            ['Last transport result',$transport ?: 'No submissions'],['Flapping',implode(', ',$flaps) ?: 'None']
        ]);
        echo '<p>Failed and unconfirmed submissions use allowance. Acceptance does not confirm inbox delivery.</p>';
        self::form();
        foreach (['test'=>'Send test email','1'=>'Pause 1 hour','6'=>'Pause 6 hours','24'=>'Pause 24 hours','off'=>'Pause indefinitely','resume'=>'Resume','defaults'=>'Restore recommended settings'] as $cmd=>$label)
            echo '<button class="button" name="command" value="'.esc_attr($cmd).'">'.esc_html($label).'</button> ';
        echo '</form><details><summary>Preview daily digest</summary><p>'.nl2br(esc_html(Olama_Alerts::digest() ?: 'No eligible activity.')).'</p></details></section>';
        echo '<section><h2>Incident recorder</h2>';
        $rows=[];
        foreach (Olama_Recorder::diagnostics() as $key=>$value) $rows[]=[$key,$value];
        Olama_Overview::table(['Diagnostic','Value'],$rows);
        echo '</section>';
        self::form();
        echo '<section><h2>General settings</h2><p>Applies to Performance Monitor and its security alerts. Local recording is independent of email.</p>';
        foreach (self::TOGGLES as $key=>$label) {
            echo '<label class="opm-toggle"><span>'.esc_html($label).'</span><input type="checkbox" role="switch" name="'.esc_attr($key).'" '.checked(1,$s[$key],false).'><i aria-hidden="true"></i></label>';
        }
        echo '<p><label>Recipients (up to five, comma separated) <input type="email" multiple class="regular-text" dir="ltr" name="recipients" value="'.esc_attr($s['recipients']).'"></label></p>
            <p>Leave blank to use the administrator address and existing security recipients.</p>
            <label>Daily review time <input type="time" required name="hour" value="'.esc_attr(get_option('olama_ops_hour','18:00')).'"> '.esc_html(wp_timezone_string()).'</label></section>';
        echo '<section><h2>Rate limits and retention</h2><p>Reserved slots must be lower than both limits. Duplicate protection is always on.</p>';
        foreach (self::NUMBERS as $key=>[$label,$min,$max]) {
            echo '<p><label>'.esc_html($label).' <input required type="number" name="'.esc_attr($key).'" min="'.$min.'" max="'.$max.'" value="'.(int)$s[$key].'"></label></p>';
        }
        echo '</section><section><h2>Incident settings</h2><p>Dashboard disables email for a signal. Watch is digest only. Info stays on the dashboard. Critical observations confirm immediately. Severity changes affect email only. Cooldown cannot shorten the global minimum.</p>
            <div class="opm-scroll"><table><thead><tr><th>Signal</th><th>Channel</th><th>Mail severity</th><th>Checks</th><th>Recovery (min)</th><th>Cooldown (min)</th></tr></thead><tbody>';
        foreach (Olama_Notifications::SIGNALS as $id=>$label) {
            $r=Olama_Notifications::rule($id,$s);
            $name='rules['.$id.']';
            echo '<tr><th>'.esc_html($label).'</th><td>';
            self::select($name.'[mode]',self::MODES,$r['mode']);
            echo '</td><td>';
            self::select($name.'[severity]',self::LEVELS,$r['severity']);
            echo '</td>';
            foreach (['confirm'=>[1,20],'recover'=>[1,1440],'cooldown'=>[0,1440]] as $key=>[$min,$max]) {
                $hidden=$id==='security' && $key!=='cooldown';
                echo '<td>'.($hidden?'—':'').'<input type="'.($hidden?'hidden':'number').'" required class="small-text" aria-label="'.esc_attr($label.' '.$key).'" name="'.esc_attr($name.'['.$key.']').'" min="'.$min.'" max="'.$max.'" value="'.(int)$r[$key].'"></td>';
            }
            echo '</tr>';
        }
        echo '</tbody></table></div><div class="opm-save"><button class="button button-primary" name="command" value="save">Save notifications</button></div></section></form>';
        self::history();
        echo '</div>';
    }

    private static function history() {
        global $wpdb;
        $filter=sanitize_text_field(wp_unslash($_GET['transport'] ?? ''));
        $page=max(1,min(1000,absint($_GET['history_page'] ?? 1)));
        $values=['All','Suppressed','Accepted','Failed','Unconfirmed','Local'];
        if (!in_array($filter,$values,true)) $filter='All';
        echo '<section><h2>Notification history</h2><form method="get"><input type="hidden" name="page" value="olama-performance-monitor"><input type="hidden" name="tab" value="notifications">';
        self::select('transport',$values,$filter);
        echo ' <button class="button">Filter</button></form>';
        $where=$filter==='All'?'':$wpdb->prepare(' WHERE status=%s',$filter);
        $data=$wpdb->get_results('SELECT * FROM '.Olama_Notifications::table().$where.' ORDER BY id DESC LIMIT 26 OFFSET '.(($page-1)*25),ARRAY_A);
        $rows=[];
        foreach (array_slice($data,0,25) as $v) $rows[]=[wp_date('M j H:i:s',$v['stamp']),Olama_Notifications::SIGNALS[$v['signal']] ?? $v['signal'],$v['severity'],$v['event'],$v['recipient'],$v['status'],$v['reason'],$v['ref']];
        Olama_Overview::table(['Time','Signal','Severity','Event','Recipient','Transport','Reason','Reference'],$rows);
        foreach ([-1=>'Previous',1=>'Next'] as $delta=>$label) {
            if ($delta<0?$page>1:count($data)>25) echo '<a class="button" href="'.esc_url(add_query_arg(['transport'=>$filter,'history_page'=>$page+$delta],Olama_Alerts::link('notifications'))).'">'.$label.'</a> ';
        }
        echo '</section>';
    }
}
