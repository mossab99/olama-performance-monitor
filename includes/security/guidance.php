<?php
defined('ABSPATH') || exit;

final class Olama_Security_Guidance {
    // Instructions are static so redacted reports never inherit paths or account identifiers.
    const STEPS = [
        'incident'=>['Investigate coordinated security changes',
            'Preserve logs and snapshots. Confirm who authorized the deployment and account changes.',
            'Restrict access and isolate unauthorized components. Review privileged sessions and rotate exposed credentials.',
            'Verify a clean deployment and review subsequent scans for recurrence.'],
        'identity'=>['Review privileged sign-ins and visibility',
            'Compare the database roster with WordPress and confirm sign-ins with the account owner.',
            'Restrict unauthorized access, revoke sessions and rotate credentials from a trusted device.',
            'Verify two-factor enrollment and compare a fresh account inventory.'],
        'indicator'=>['Investigate a security indicator',
            'Preserve the file, timestamps and relevant logs. Ask the security lead to compare the match with a trusted release before making changes.',
            'If unexplained, start incident response and check related changes. Do not approve the file.',
            'Document the match and verify the deployed copy against the trusted source.'],
        'upload'=>['Check executable files in uploads',
            'Have the site maintainer inspect a copy as text. Match the contents and hash with the plugin that created it. Do not open the file by URL.',
            'If the plugin owner cannot explain it, preserve the file and logs and escalate for containment. Leave approval off.',
            'Verify the exact contents against a trusted source and run a fresh uploads scan.'],
        'mu'=>['Confirm who installed the must-use plugin',
            'Must-use plugins load automatically. Ask the hosting or deployment owner for the matching release and compare the file hash.',
            'If ownership is unknown, preserve a copy and review recent deployments with the security lead before changing the loader.',
            'Verify its source, expected hash and purpose. Recheck the site after any approved remediation.'],
        'access'=>['Verify privileged access',
            'Open the user record. Confirm the owner, current role and individual capabilities against the access approval with a second administrator.',
            'If unauthorized, preserve the audit trail, have a trusted administrator revoke unexpected privileges and sessions, and review recent changes.',
            'Confirm only approved access remains. If the user is gone, verify the removal in the audit log.'],
        'worker'=>['Verify the browser service worker',
            'Compare the deployed script hash with the approved release or cleanup script. Confirm the intended registration with the developer.',
            'If the change is unexplained, preserve the script and ask the maintainer to review its browser scope and deployment history.',
            'Check the served script and browser registrations after remediation. Confirm the expected hash on a fresh scan.'],
        'index'=>['Verify upload directory index files',
            'Read a copy as text and compare with the generating plugin. A directory guard may be intentional. Its filename alone proves nothing.',
            'If it contains unexpected behavior, preserve the evidence and escalate. Never approve a directory or a filename pattern.',
            'Only approve the reviewed file hash after verifying its source and full contents.'],
        'core'=>['Verify changed WordPress core files',
            'Compare the first detection with the update log. Ask the site maintainer to run wp core verify-checksums for this installation and locale.',
            'Preserve unexplained differences and review them against the official release before restoring any files.',
            'Confirm checksum verification succeeds and the update was authorized.'],
        'file'=>['Compare monitored files with the deployment',
            'Match the path and hash with the approved release or private configuration backup. Confirm missing files were intentionally retired.',
            'Escalate unexpected differences to the deployment owner. Keep configuration secrets out of tickets.',
            'Recheck the deployed version and confirm the expected file is present or intentionally absent.'],
        'plugin'=>['Reconcile plugin changes',
            'Compare the plugin directory with the approved inventory and release history. Check both active and inactive plugins.',
            'Ask the release owner to investigate additions, removals or renames that lack a deployment record.',
            'Verify the intended version and activation status against the release and rescan.'],
        'update'=>['Confirm scheduled updates',
            'Match the component, date and installed version with the WordPress or deployment update log.',
            'Investigate updates outside the maintenance window before trusting changed files.',
            'Confirm the release source and check the next completed scan for unexpected differences.'],
        'registration'=>['Check account registration policy',
            'Review membership settings, the default role and recent accounts against expected enrollment activity.',
            'If unapproved, ask an administrator to restore the approved policy and review newly granted access.',
            'Verify a test registration receives only the intended role.'],
        'link'=>['Review a skipped symbolic link',
            'Have the host confirm the link destination and deployment purpose. The scanner skipped this path.',
            'If the destination is unexpected, preserve the link metadata and escalate to the hosting administrator.',
            'Verify the intended target and review its contents separately.'],
        'schedule'=>['Restore scheduled checks',
            'Check Tools → Site Health for missed scheduled events and loopback errors. Confirm the server runs due WordPress jobs for this site.',
            'If the heartbeat stays stale, ask the host to check the site-specific cron schedule and PHP errors.',
            'Confirm the heartbeat advances and the scan reaches COMPLETED.'],
        'other'=>['Verify the recorded change',
            'Compare the evidence and first detection time with the approved change log. Ask the affected service owner to confirm the change.',
            'Preserve unexplained changes and escalate to the security lead.',
            'Confirm the intended state in a fresh scan before closing.'],
    ];

    public static function group($row) {
        $path=$row['object_key'];
        $type=$row['event_type'];
        if (in_array($type,['security_cluster','artifact_return'],true)) return 'incident';
        if (strpos($type,'ol_login_')===0) return 'identity';
        if (in_array($type,['auth_burst','auth_sequence','visibility_gap','factor_missing'],true)) return 'identity';
        if (stripos($row['title'],'known ioc')!==false) return 'indicator';
        if (strpos($type,'symlink')!==false) return 'link';
        if ($type==='executable_upload') return strtolower(basename($path))==='index.php'?'index':'upload';
        if (strpos($path,'mu-plugins/')===0) return 'mu';
        if ($type==='expected_update') return 'update';
        if ($row['category']==='files') {
            return preg_match('~^(wp-(?:login|activate|signup|settings|load|trackback|mail|cron|blog-header|comments-post|links-opml)\.php|xmlrpc\.php|wp-includes/|wp-admin/)~',$path)?'core':'file';
        }
        return ['service_worker'=>'worker','users'=>'access','registration'=>'registration','plugins'=>'plugin',
            'operations'=>'schedule','scan'=>'schedule','uploads'=>'upload','updates'=>'update'][$row['category']] ?? 'other';
    }

    public static function plan($details=false) {
        global $wpdb;
        $extra=$details?',first_seen,occurrence_count,old_hash,new_hash,evidence':'';
        $rows=$wpdb->get_results("SELECT id,severity,event_type,category,title,object_key,last_seen,status$extra
            FROM {$wpdb->prefix}olama_security_events WHERE status IN ('OPEN','ACKNOWLEDGED')
            AND severity IN ('CRITICAL','HIGH','WARNING') ORDER BY FIELD(severity,'CRITICAL','HIGH','WARNING'),last_seen DESC,id DESC LIMIT 250",ARRAY_A);
        $groups=[];
        foreach ($rows as $row) {
            $key=self::group($row);
            $groups[$key][]=$row;
        }
        $ordered=[];
        foreach (['CRITICAL','HIGH','WARNING'] as $severity) {
            foreach (self::STEPS as $k=>$steps) {
                if (($groups[$k][0]['severity'] ?? '')===$severity) $ordered[$k]=$groups[$k];
            }
        }
        return $ordered;
    }

    public static function summary($groups) {
        $out=[];
        foreach ($groups as $key=>$rows) {
            [$title,$action,$escalate,$verify]=self::STEPS[$key];
            $out[$key]=compact('title','action','escalate','verify')+['count'=>count($rows),'severity'=>$rows[0]['severity']];
        }
        return $out;
    }

    public static function url($key) {
        return admin_url('admin.php?page=olama-security-monitor&tab=findings#review-'.$key);
    }

    public static function priorities($groups) {
        if (!$groups) return;
        echo '<section class="olama-security-panel os-plan"><h2>Start here</h2><p>These findings need verification. Repeated observations of one change do not establish repeated attacks.</p><ol>';
        foreach (array_slice($groups,0,4,true) as $key=>$rows) {
            [$title,$step]=self::STEPS[$key];
            echo '<li><a href="'.esc_url(self::url($key)).'">'.esc_html($title).' ('.count($rows).')</a><code>'.esc_html($rows[0]['object_key']).'</code><p>'.esc_html($step).'</p></li>';
        }
        echo '</ol><a class="button" href="'.esc_url(admin_url('admin.php?page=olama-security-monitor&tab=findings')).'">Review all findings</a></section>';
    }
}
