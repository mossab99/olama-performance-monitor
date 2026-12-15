<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_Admin {
    public function init(){add_action('admin_menu',array($this,'menu'),20);add_action('admin_init',array($this,'actions'));add_action('admin_enqueue_scripts',array($this,'assets'));}
    public static function capability(){return apply_filters('olama_security_capability','manage_options');}
    public function menu(){add_submenu_page('olama-tools','Security Monitor','Security Monitor',self::capability(),'olama-security-monitor',array($this,'render'));}
    public function assets(){$page=isset($_GET['page'])?sanitize_key(wp_unslash($_GET['page'])):'';if('olama-security-monitor'===$page){wp_enqueue_style('olama-security-monitor',OLAMA_PERF_URL.'assets/security-admin.css',array(),OLAMA_PERF_VERSION);}}
    public function actions(){if(empty($_POST['olama_security_action'])){return;}if(!current_user_can(self::capability())){wp_die(esc_html__('You do not have permission to manage security monitoring.','olama-performance-monitor'));}check_admin_referer('olama_security_action');$action=sanitize_key(wp_unslash($_POST['olama_security_action']));$message='updated';
        if('run_scan'===$action){Olama_Security_Scanner::queue('foundation');$message='scan_queued';}
        elseif('create_baseline'===$action){$name=isset($_POST['baseline_name'])?sanitize_text_field(wp_unslash($_POST['baseline_name'])):'Trusted baseline';$message=Olama_Security_Baseline::create($name,get_current_user_id())?'baseline_created':'run_foundation_scan_first';}
        elseif('event_status'===$action){Olama_Security_Events::transition(absint($_POST['event_id']??0),sanitize_key(wp_unslash($_POST['event_status']??'')),get_current_user_id());$message='event_updated';}
        elseif ('approve_upload'===$action) {
            $message=$this->approve_upload(absint($_POST['event_id'] ?? 0),sanitize_text_field($_POST['reviewed_hash'] ?? ''))?'upload_approved':'approval_failed';
        }
        elseif('save_settings'===$action){$this->save_settings();Olama_Security_Scheduler::reschedule();$message='settings_saved';}
        wp_safe_redirect(add_query_arg(array('page'=>'olama-security-monitor','tab'=>sanitize_key(wp_unslash($_POST['return_tab']??'overview')),'olama_security_message'=>$message),admin_url('admin.php')));exit;
    }
    public function render(){if(!current_user_can(self::capability())){wp_die(esc_html__('You do not have permission to view security findings.','olama-performance-monitor'));}$tab=isset($_GET['tab'])?sanitize_key(wp_unslash($_GET['tab'])):'overview';if(!in_array($tab,array('overview','findings','baseline','access','settings'),true)){$tab='overview';}echo '<div class="wrap olama-security-admin"><h1>Olama Security Monitor</h1>';$this->notice();$this->tabs($tab);if('findings'===$tab){Olama_Security_Intelligence::panel(true);$this->findings();}elseif('access'===$tab){Olama_Security_Intelligence::access_page();}elseif('baseline'===$tab){$this->baseline();}elseif('settings'===$tab){$this->settings();}else{$this->overview();}echo '</div>';}
    private function overview(){$counts=Olama_Security_Events::counts();$health=Olama_Security_Health::state();$baseline=Olama_Security_Baseline::active();$status=$counts['CRITICAL']?'CRITICAL':(!$baseline?'UNKNOWN':($counts['HIGH']||$counts['WARNING']||$health['stale']||$health['paused']?'WARNING':'HEALTHY'));global $wpdb;$scan=$wpdb->get_row("SELECT * FROM {$wpdb->prefix}olama_security_scans ORDER BY id DESC LIMIT 1",ARRAY_A);echo '<section class="olama-security-status is-'.esc_attr(strtolower($status)).'"><span>Security status</span><strong>'.esc_html($status).'</strong><small>'.esc_html($baseline?'Evidence-based status; this does not guarantee the site cannot be compromised.':'TRUSTED SECURITY BASELINE NOT CREATED').'</small></section>';
        if ($health['paused']) echo '<p>Quick scans are paused. Review Security Monitor settings before relying on recent results.</p>';
        if ($health['stale'] || ($scan['status'] ?? '')==='WAITING') {
            echo '<section class="olama-security-panel os-cron"><h2>'.($health['stale']?'Restore scheduled monitoring':'Scan in progress').'</h2>';
            if ($health['stale']) {
                echo '<p>The heartbeat is overdue. Check <a href="'.esc_url(admin_url('site-health.php')).'">Tools → Site Health</a> for missed events and loopback failures. Ask the host to verify a scheduler runs due WordPress jobs every minute for <strong>'.esc_html(wp_parse_url(home_url(),PHP_URL_HOST)).'</strong>.</p>';
            }
            if (($scan['status'] ?? '')==='WAITING') echo '<p>Scan #'.(int)$scan['id'].' is between batches. Refresh after the next scheduled run and check that the item count increases from '.(int)$scan['items_checked'].'. Avoid queuing a second scan.</p>';
            echo '<p>Verify that the heartbeat advances within five minutes of a successful run and the scan eventually reaches COMPLETED.</p></section>';
        }
        Olama_Security_Intelligence::panel();
        Olama_Security_Guidance::priorities(Olama_Security_Guidance::plan());
        echo '<div class="olama-security-cards">';foreach(array('Critical'=>$counts['CRITICAL'],'High'=>$counts['HIGH'],'Warning'=>$counts['WARNING'],'Last heartbeat'=>empty($health['heartbeat']['timestamp'])?'Never':wp_date('Y-m-d H:i:s',$health['heartbeat']['timestamp']),'Last scan'=>$scan?$scan['status'].' #'.$scan['id']:'Never','Baseline'=>$baseline?$baseline['name']:'Not created') as $label=>$value){echo '<article><span>'.esc_html($label).'</span><strong>'.esc_html($value).'</strong></article>';}echo '</div><section class="olama-security-panel"><h2>Foundation monitoring</h2><p>Privileged users, registration, plugins, MU plugins, drop-ins, critical files, uploads, Service Workers, self-integrity, scheduler and IOC checks.</p>';$this->button('Run Foundation Scan','run_scan');echo '</section>';}
    private function findings() {
        $groups=Olama_Security_Guidance::plan(true);
        echo '<section class="olama-security-panel os-plan"><h2>Review queue</h2>';
        if (!$groups) {
            echo '<p>No active findings recorded. Confirm the latest scan completed.</p></section>';
            return;
        }
        echo '<p>Showing up to 250 findings by priority. Observations count repeat detections, not separate incidents. Acknowledging records your review. Resolving closes the alert without changing the file or account.</p><div class="os-jump">';
        foreach ($groups as $key=>$rows) {
            echo '<a href="#review-'.esc_attr($key).'">'.esc_html(Olama_Security_Guidance::STEPS[$key][0]).' · '.count($rows).'</a>';
        }
        echo '</div></section>';
        foreach ($groups as $key=>$rows) {
            [$title,$step,$unverified,$verify]=Olama_Security_Guidance::STEPS[$key];
            echo '<section class="olama-security-panel os-group" id="review-'.esc_attr($key).'"><h2>'.esc_html($title).' ('.count($rows).')</h2>';
            echo '<div class="os-steps">';
            foreach (['Do this first'=>$step,'If unexplained'=>$unverified,'Before closing'=>$verify] as $name=>$body) {
                echo '<div><strong>'.esc_html($name).'</strong><p>'.esc_html($body).'</p></div>';
            }
            echo '</div>';
            foreach ($rows as $row) {
                $id=(int)$row['id'];
                $event=$row;
                echo '<article class="os-row"><div><span class="security-badge is-'.esc_attr(strtolower($row['severity'])).'">'.esc_html($row['severity']).'</span> <strong>'.esc_html($row['title']).'</strong>';
                echo '<p><code>'.esc_html($row['object_key']).'</code></p>';
                if ($row['category']==='users' && ctype_digit((string)$row['object_key']) && current_user_can('edit_user',(int)$row['object_key'])) {
                    $url=get_edit_user_link((int)$row['object_key']);
                    if ($url) echo '<a href="'.esc_url($url).'">Review user #'.(int)$row['object_key'].'</a>';
                }
                if ($row['object_key']==='/nochain-sw.js' && class_exists('Olama_Security_Service_Worker')) {
                    echo '<p>'.(hash_equals(Olama_Security_Service_Worker::CLEANUP_HASH,(string)$event['new_hash'])?'The recorded hash matches the temporary cleanup script. Check with the maintainer whether cleanup is complete before retiring it.':'The recorded hash does not match the bundled cleanup reference. Compare the deployed script with the approved release.').'</p>';
                }
                $state=Olama_Security_Intelligence::state($row);
                if ($state) echo '<p><strong>Current check · '.esc_html($state).'</strong></p>';
                echo '<details><summary>Evidence · Last seen '.esc_html($row['last_seen']).'</summary>';
                echo '<p>First seen '.esc_html($event['first_seen']).' · '.(int)$event['occurrence_count'].' observations · '.esc_html($row['status']).'</p>';
                foreach (['old_hash'=>'Reference SHA-256','new_hash'=>'Observed SHA-256'] as $field=>$label) {
                    if (!empty($event[$field])) echo '<p>'.esc_html($label).' <code>'.esc_html($event[$field]).'</code></p>';
                }
                echo '<pre>'.esc_html($event['evidence']).'</pre></details></div><div>';
                if ($row['status']==='OPEN') $this->event_button($id,'ACKNOWLEDGED','Acknowledge');
                else echo '<strong>Acknowledged</strong> ';
                $this->event_button($id,'RESOLVED','Resolve');
                if ($row['event_type']==='executable_upload' && $key!=='indicator' && !empty($event['new_hash'])) {
                    echo '<details><summary>Approve verified copy</summary><p>Only after checking the full contents against a trusted source.</p>';
                    $this->button('Approve exact hash','approve_upload',['event_id'=>$id,'reviewed_hash'=>$event['new_hash'],'return_tab'=>'findings'],'button button-small');
                    echo '</details>';
                }
                echo '</div></article>';
            }
            echo '</section>';
        }
    }
    private function baseline(){$base=Olama_Security_Baseline::active();$items=Olama_Security_Baseline::active_items();$initial=(array)get_option(OLAMA_SECURITY_OPTION_INITIAL_REFERENCE,array());$snapshot=(array)get_option('olama_security_last_foundation_snapshot',array());$groups=array('privileged_user'=>'Privileged users','registration'=>'Registration','plugin_recognized'=>'Recognized plugins','plugin_filesystem'=>'Filesystem plugin entries','mu_plugin'=>'MU plugins','dropin'=>'Drop-ins','critical_file'=>'Critical and self-integrity files','approved_upload'=>$base?'Approved executable uploads':'Executable uploads found','service_worker'=>'Service Workers');$counts=array_fill_keys(array_keys($groups),0);foreach($items as $item){if(isset($counts[$item['item_type']])){$counts[$item['item_type']]++;}}if(!$base&&empty($snapshot['items'])){$counts['privileged_user']=count($initial['privileged_users']??array());$counts['plugin_recognized']=count($initial['plugins']['recognized']??array());$counts['plugin_filesystem']=count($initial['plugins']['filesystem']??array());$counts['critical_file']=count($initial['files']??array());}elseif(!$base){foreach($snapshot['items'] as $item){if(isset($counts[$item['type']])){$counts[$item['type']]++;}}}$counts['approved_upload']=$base?$counts['approved_upload']:count((array)get_option('olama_security_initial_upload_reference',array()));echo '<section class="olama-security-panel"><h2>Trusted baseline</h2>';if($base){echo '<p><strong>'.esc_html($base['name']).'</strong> — '.esc_html($base['created_at']).' — version '.esc_html($base['baseline_version']).'</p>';}else{echo '<p>No trusted baseline exists. Counts below are unreviewed installation evidence, not approved state.</p>';}echo '<table class="widefat striped"><thead><tr><th>Section</th><th>Items</th><th>State</th></tr></thead><tbody>';foreach($groups as $key=>$label){echo '<tr><td>'.esc_html($label).'</td><td>'.esc_html($counts[$key]).'</td><td>'.esc_html($base?'APPROVED BASELINE':('approved_upload'===$key?'UNREVIEWED — INDIVIDUAL APPROVAL REQUIRED':'UNREVIEWED FOUNDATION SCAN')).'</td></tr>';}echo '</tbody></table><p>Replacing the baseline never automatically approves executable uploads.</p><form method="post">';wp_nonce_field('olama_security_action');echo '<input type="hidden" name="olama_security_action" value="create_baseline"><input type="hidden" name="return_tab" value="baseline"><label>Baseline name <input name="baseline_name" value="'.esc_attr('Trusted baseline '.wp_date('Y-m-d')).'" required></label> ';submit_button($base?'Replace Trusted Baseline':'Create Trusted Baseline','primary','submit',false,array('onclick'=>"return confirm('Create a trusted baseline from reviewed foundation state? Existing executable uploads are not bulk-approved.');"));echo '</form></section>';}
    private function settings(){$s=Olama_Security_Installer::settings();echo '<section class="olama-security-panel"><h2>Settings</h2><form method="post">';wp_nonce_field('olama_security_action');echo '<input type="hidden" name="olama_security_action" value="save_settings"><input type="hidden" name="return_tab" value="settings"><table class="form-table">';$this->check('Pause scheduled scans','scans_paused',$s['scans_paused']);$this->number('Quick scan interval (seconds)','quick_interval',$s['quick_interval'],60);$this->number('Heartbeat stale threshold (seconds)','heartbeat_stale',$s['heartbeat_stale'],300);$this->text('Email recipients','email_recipients',$s['email_recipients']);$this->number('Alert cooldown (seconds)','alert_cooldown',$s['alert_cooldown'],60);foreach(array('reg_10_warning'=>'10-minute warning','reg_10_critical'=>'10-minute critical','reg_60_warning'=>'Hourly warning','reg_60_critical'=>'Hourly critical','retention_days'=>'Retention days') as $key=>$label){$this->number($label,$key,$s[$key],1);}$this->check('Public registration explicitly approved','public_registration_approved',$s['public_registration_approved']);$this->check('Store full IP addresses','store_full_ip',$s['store_full_ip']);echo '<tr><th>Custom IOC strings</th><td><textarea name="custom_iocs" rows="8" class="large-text code">'.esc_textarea($s['custom_iocs']).'</textarea><p class="description">One literal string per line. Regular expressions are not supported.</p></td></tr></table>';submit_button('Save Security Settings');echo '</form></section>';}
    private function save_settings(){$old=Olama_Security_Installer::settings();$new=$old;foreach(array('scans_paused','public_registration_approved','store_full_ip') as $key){$new[$key]=empty($_POST[$key])?0:1;}foreach(array('quick_interval','heartbeat_stale','alert_cooldown','reg_10_warning','reg_10_critical','reg_60_warning','reg_60_critical','retention_days') as $key){$new[$key]=max(1,absint($_POST[$key]??$old[$key]));}$new['quick_interval']=max(60,$new['quick_interval']);$new['heartbeat_stale']=max(300,$new['heartbeat_stale']);$new['email_recipients']=implode(',',array_filter(array_map('sanitize_email',preg_split('/[,\s]+/',wp_unslash($_POST['email_recipients']??'')))));$lines=preg_split('/\R+/',wp_unslash($_POST['custom_iocs']??''));$new['custom_iocs']=implode("\n",array_slice(array_filter(array_map('sanitize_text_field',$lines)),0,200));if($new['scans_paused']&&!$old['scans_paused']){$new['paused_by']=get_current_user_id();$new['paused_at']=time();Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'audit','event_type'=>'scans_paused','object_type'=>'scheduler','object_key'=>'scheduled-scans','title'=>'Scheduled security scans paused'));}elseif(!$new['scans_paused']){$new['paused_by']=0;$new['paused_at']=0;}update_option(OLAMA_SECURITY_OPTION_SETTINGS,$new,false);}
    private function approve_upload($id,$reviewed) {
        global $wpdb;
        $event=Olama_Security_Events::get($id);
        $base=Olama_Security_Baseline::active();
        if (!$event || !$base || $event['event_type']!=='executable_upload' ||
            !in_array($event['status'],['OPEN','ACKNOWLEDGED'],true) || !$reviewed ||
            !hash_equals((string)$event['new_hash'],$reviewed)) return false;
        $evidence=json_decode($event['evidence'],true);
        if (!is_array($evidence) || !empty($evidence['ioc']) || Olama_Security_Guidance::group($event)==='indicator') return false;
        $uploads=wp_get_upload_dir();
        if (empty($uploads['basedir']) || is_link($uploads['basedir'])) return false;
        $root=realpath($uploads['basedir']);
        if (!$root) return false;
        $file=$root;
        foreach (explode('/',$event['object_key']) as $part) {
            if (in_array($part,['','.','..'],true)) return false;
            $file.=DIRECTORY_SEPARATOR.$part;
            if (is_link($file)) return false;
        }
        if (!is_file($file) || !is_readable($file) || !hash_equals($reviewed,(string)hash_file('sha256',$file))) return false;
        $table=$wpdb->prefix.'olama_security_baseline_items';
        $where=['baseline_id'=>$base['id'],'item_type'=>'approved_upload','item_key'=>$event['object_key']];
        $data=['hash_value'=>$reviewed,'metadata'=>'{}','review_status'=>'APPROVED','approved_by'=>get_current_user_id(),'approved_at'=>current_time('mysql')];
        $exists=$wpdb->get_var($wpdb->prepare("SELECT id FROM $table WHERE baseline_id=%d AND item_type='approved_upload' AND item_key=%s",$base['id'],$event['object_key']));
        $ok=$exists?$wpdb->update($table,$data,$where):$wpdb->insert($table,$where+$data);
        return false!==$ok && Olama_Security_Events::transition($id,'APPROVED_CHANGE',get_current_user_id());
    }
    private function tabs($active){echo '<nav class="nav-tab-wrapper">';foreach(array('overview'=>'Overview','findings'=>'Incidents','baseline'=>'Integrity','access'=>'Access','settings'=>'Settings') as $key=>$label){echo '<a class="nav-tab '.($key===$active?'nav-tab-active':'').'" href="'.esc_url(admin_url('admin.php?page=olama-security-monitor&tab='.$key)).'">'.esc_html($label).'</a>';}echo '</nav>';}
    private function button($label,$action,$fields=array(),$class='button button-primary'){echo '<form method="post" class="olama-security-inline">';wp_nonce_field('olama_security_action');echo '<input type="hidden" name="olama_security_action" value="'.esc_attr($action).'">';foreach($fields as $k=>$v){echo '<input type="hidden" name="'.esc_attr($k).'" value="'.esc_attr($v).'">';}echo '<button class="'.esc_attr($class).'">'.esc_html($label).'</button></form>';}
    private function event_button($id,$status,$label){$this->button($label,'event_status',array('event_id'=>$id,'event_status'=>$status,'return_tab'=>'findings'),'button button-small');}
    private function notice(){
        if (($_GET['olama_security_message'] ?? '')==='approval_failed') {
            echo '<div class="notice notice-error inline"><p>Approval failed. Check the trusted baseline and run a fresh scan to verify the current file hash and evidence.</p></div>';
            return;
        }
        if(!empty($_GET['olama_security_message'])){echo '<div class="notice notice-success is-dismissible"><p>'.esc_html(str_replace('_',' ',sanitize_key(wp_unslash($_GET['olama_security_message'])))).'.</p></div>';}}
    private function number($label,$key,$value,$min){echo '<tr><th>'.esc_html($label).'</th><td><input type="number" name="'.esc_attr($key).'" min="'.esc_attr($min).'" value="'.esc_attr($value).'"> </td></tr>';}
    private function text($label,$key,$value){echo '<tr><th>'.esc_html($label).'</th><td><input type="text" class="regular-text" name="'.esc_attr($key).'" value="'.esc_attr($value).'"></td></tr>';}
    private function check($label,$key,$value){echo '<tr><th>'.esc_html($label).'</th><td><label><input type="checkbox" name="'.esc_attr($key).'" value="1" '.checked($value,1,false).'> Enabled</label></td></tr>';}
}
