<?php

if (!defined('ABSPATH')) { exit; }

class Olama_Security_Events {
    public static function record($data) {
        global $wpdb;
        $data = wp_parse_args($data, array('severity'=>'INFO','category'=>'system','event_type'=>'notice','object_type'=>'system','object_key'=>'','title'=>'Security event','description'=>'','old_hash'=>null,'new_hash'=>null,'evidence'=>array(),'actor_user_id'=>get_current_user_id()));
        $data['severity'] = self::severity($data['severity']);
        $identity = array(sanitize_key($data['event_type']), sanitize_key($data['object_type']), self::normalize_key($data['object_key']), isset($data['identity']) ? sanitize_text_field($data['identity']) : '');
        $fingerprint = hash('sha256', implode('|', $identity));
        $now = current_time('mysql');
        $table = $wpdb->prefix . 'olama_security_events';
        $existing = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$table} WHERE fingerprint = %s", $fingerprint), ARRAY_A);
        $reopened = $existing && in_array($existing['status'], array('RESOLVED', 'APPROVED_CHANGE'), true);
        $escalated = $existing && self::rank($data['severity']) > self::rank($existing['severity']);
        if ($existing && !$reopened && $data['severity']==='WARNING' && $existing['severity']==='CRITICAL'
            && !empty($existing['new_hash']) && $existing['new_hash']!==$data['new_hash']) {
            $data['severity']='CRITICAL';
        }
        $evidence = self::evidence($data['evidence'], $existing, $reopened);

        if ($existing) {
            $status = $reopened || $escalated ? 'OPEN' : $existing['status'];
            $wpdb->query($wpdb->prepare("UPDATE {$table} SET updated_at=%s,last_seen=%s,occurrence_count=occurrence_count+1,severity=%s,title=%s,status=%s,resolved_at=%s,evidence=%s,old_hash=%s,new_hash=%s WHERE fingerprint=%s", $now, $now, $data['severity'], sanitize_text_field($data['title']), $status, null, $evidence, $data['old_hash'], $data['new_hash'], $fingerprint));
            $id = (int) $existing['id'];
        } else {
            $wpdb->insert($table, array('created_at'=>$now,'updated_at'=>$now,'severity'=>$data['severity'],'category'=>sanitize_key($data['category']),'event_type'=>sanitize_key($data['event_type']),'object_type'=>sanitize_key($data['object_type']),'object_key'=>self::normalize_key($data['object_key']),'title'=>sanitize_text_field($data['title']),'description'=>sanitize_textarea_field($data['description']),'fingerprint'=>$fingerprint,'old_hash'=>$data['old_hash'],'new_hash'=>$data['new_hash'],'status'=>'OPEN','first_seen'=>$now,'last_seen'=>$now,'occurrence_count'=>1,'actor_user_id'=>$data['actor_user_id'] ? absint($data['actor_user_id']) : null,'masked_ip'=>self::request_ip(),'evidence'=>$evidence), array('%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%d','%d','%s','%s'));
            $id = (int) $wpdb->insert_id;
            if (!$id) { // Concurrent UNIQUE collision.
                $wpdb->query($wpdb->prepare("UPDATE {$table} SET updated_at=%s,last_seen=%s,occurrence_count=occurrence_count+1 WHERE fingerprint=%s", $now, $now, $fingerprint));
                $id = (int) $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE fingerprint=%s", $fingerprint));
            }
        }
        $event = self::get($id);
        if ($event && 'CRITICAL' === $data['severity'] && ($reopened || $escalated || !$existing)) {
            do_action('olama_security_critical_event', $event, array('reopened'=>$reopened,'escalated'=>$escalated));
        }
        if ($event && (!$existing || $reopened)) do_action('olama_new_security_signal',$event['event_type']);
        return $id;
    }

    public static function get($id) { global $wpdb; return $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}olama_security_events WHERE id=%d", absint($id)), ARRAY_A); }

    public static function transition($id, $status, $user_id) {
        global $wpdb;
        $allowed = array('ACKNOWLEDGED','RESOLVED','APPROVED_CHANGE');
        $status = strtoupper(sanitize_key($status));
        if (!in_array($status, $allowed, true)) { return false; }
        $data = array('status'=>$status,'updated_at'=>current_time('mysql'));
        if ('ACKNOWLEDGED' === $status) { $data['acknowledged_by']=absint($user_id); $data['acknowledged_at']=current_time('mysql'); }
        if ('RESOLVED' === $status) { $data['resolved_at']=current_time('mysql'); }
        $ok = $wpdb->update($wpdb->prefix.'olama_security_events', $data, array('id'=>absint($id)));
        if (false !== $ok) { self::record(array('severity'=>'INFO','category'=>'audit','event_type'=>'event_transition','object_type'=>'event','object_key'=>(string) absint($id),'title'=>'Security finding state changed','description'=>'Finding changed to '.$status,'identity'=>$status.'|'.time(),'actor_user_id'=>$user_id)); }
        return false !== $ok;
    }

    public static function counts() {
        global $wpdb; $rows=$wpdb->get_results("SELECT severity,COUNT(*) amount FROM {$wpdb->prefix}olama_security_events WHERE status IN ('OPEN','ACKNOWLEDGED') GROUP BY severity",ARRAY_A); $out=array('CRITICAL'=>0,'HIGH'=>0,'WARNING'=>0,'INFO'=>0); foreach($rows as $row){$out[$row['severity']]=(int)$row['amount'];} return $out;
    }

    private static function evidence($value, $existing, $reopened) {
        $safe = self::redact(is_array($value) ? $value : array('detail'=>(string)$value));
        if ($reopened) { $safe['reopened_count'] = 1 + (int) (isset($existing['evidence']) && is_array(json_decode($existing['evidence'], true)) ? (json_decode($existing['evidence'], true)['reopened_count'] ?? 0) : 0); $safe['last_transition']='REOPENED'; }
        $json = wp_json_encode($safe);
        return strlen($json) > 8192 ? wp_json_encode(array('truncated'=>true,'summary'=>substr(sanitize_text_field(wp_strip_all_tags($json)),0,7900))) : $json;
    }

    public static function redact($value) {
        if (is_array($value)) { $out=array(); foreach(array_slice($value,0,50,true) as $k=>$v){ if(preg_match('/password|passwd|token|api[_-]?key|secret|authorization|cookie|nonce|private[_-]?key/i',(string)$k)){ $out[sanitize_key($k)]='[REDACTED]'; } else { $out[sanitize_key($k)] = is_array($v) ? self::redact($v) : substr(sanitize_text_field((string)$v),0,1000); } } return $out; }
        return substr(preg_replace('/(password|passwd|token|api[_-]?key|secret|authorization|cookie)\s*[:=]\s*\S+/i','$1=[REDACTED]',sanitize_text_field((string)$value)),0,1000);
    }

    private static function normalize_key($key) { return str_replace('\\','/',substr(sanitize_text_field((string)$key),0,1000)); }
    private static function severity($severity) { $severity=strtoupper(sanitize_key($severity)); return in_array($severity,array('INFO','WARNING','HIGH','CRITICAL'),true)?$severity:'INFO'; }
    private static function rank($severity) { return array_search($severity,array('INFO','WARNING','HIGH','CRITICAL'),true); }
    private static function request_ip() { $ip=isset($_SERVER['REMOTE_ADDR'])?sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])):''; $settings=Olama_Security_Installer::settings(); if(!empty($settings['store_full_ip'])){return filter_var($ip,FILTER_VALIDATE_IP)?$ip:'';} if(filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)){ $p=explode('.',$ip);$p[3]='0';return implode('.',$p);} if(filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV6)){return implode(':',array_slice(explode(':',$ip),0,4)).'::';} return ''; }
}
