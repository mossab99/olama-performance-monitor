# Olama Performance Monitor 2.2.0-beta.2

## Recorder and notification update

The previous recorder used a 60-second WP-Cron recurrence, initially registered from an authorized admin visit. An unsuccessful exam write could also schedule an expedited check. The live dashboard, AJAX polling, REST and Heartbeat do not drive the clock. A gap over 150 seconds immediately qualified for mail, two quiet checks sent recovery and the next gap discarded the previous send flag. There was no cross-worker budget. These stored alert flags were options, not transients. The bundled security sender separately used transient cooldowns.

The recorder uses MySQL connection-owned named locks. Release is automatic on disconnect or session expiration. A live but hung owner is never preempted. Use a single MySQL writer with connection affinity. The new regular check measures elapsed time separately from expedited collection. The 150-second threshold still exposes a missed interval with jitter. A delayed check alone does not imply an LMS failure. Observe regular attempt gaps, success timestamps, errors, duration and the event schedule together. A long attempt gap with short successful runs suggests dispatch delays. Slow runs or failures warrant checking PHP-FPM and database logs. The rolling collection window still caps backfill at ten minutes.

### Deployment on lms.olama.online

1. Test the ZIP on staging. Back up the current plugin directory and database outside the document root. Avoid peak exams. Install the ZIP using Plugins → Add Plugin → Upload Plugin → Replace current with uploaded. Keep the repository deployment source aligned before the next automated deployment.
2. Open Olama Tools → Performance Monitor → Settings → Notifications with administrator access. Confirm email is disabled. Keep General → Background recording enabled. Existing evidence stays in place. The installer adds the prefixed olama_monitor_mail table with indexed times, budget, signal and status, plus policy and runtime options. No Postfix changes are made.
3. Check CloudPanel → Sites → lms.olama.online → Cron Jobs, external schedulers, system timers and system cron before adding any runner. As the CloudPanel site user, verify the site root, CLI version, WP-CLI and lock utility. The commands assume the standard CloudPanel home layout and PHP 8.4. Substitute the actual document root or binary if the checks differ.

```sh
cd "$HOME/htdocs/lms.olama.online" && test -r wp-cron.php && pwd
/usr/bin/php8.4 -v
command -v flock wp
wp option get home
wp cron event list --fields=hook,next_run_gmt,recurrence | grep olama_ops_tick
crontab -l
systemctl list-timers --all | grep -Ei 'wordpress|wp-cron|olama'
grep -EH 'wp-cron|wp cron event' /etc/crontab /etc/cron.d/* 2>/dev/null
```

4. If there is no reliable runner, add one **site user** job under Cron Jobs. Set minute, hour, day, month and weekday each to * (every minute). Paste this command in the command field without the schedule prefix.

```sh
cd "$HOME/htdocs/lms.olama.online" && /usr/bin/flock -n "$HOME/.olama-wp-cron.lock" /usr/bin/php8.4 -f wp-cron.php >> "$HOME/olama-wp-cron.log" 2>&1
```

This dispatches all due WordPress jobs, including unrelated scheduled work. It bypasses HTTP caching and loopback restrictions. Keep automatic WP-Cron enabled until a replacement has been verified. Do not run two external schedulers. Check log rotation if retaining the diagnostic log.

5. From the site root, run the following checks twice several minutes apart without forcing the event. If WP-CLI is absent use the Notifications diagnostics and CloudPanel job logs. Check at least 15 minutes of activity, including low-traffic periods. Expect one recurring job, regular CLI attempts about 60 seconds apart, advancing successes, zero consecutive failures and no new monitor mail submissions with mail off.

```sh
wp cron event list --fields=hook,next_run_gmt,recurrence | grep olama_ops_tick
wp option get olama_ops_runtime --format=json
wp option get olama_ops_regular
wp eval 'print_r(Olama_Notifications::stats());'
tail -n 30 "$HOME/olama-wp-cron.log"
```

6. Keep email off while the mailbox is full. Resolve the mailbox quota separately. Transport acceptance cannot establish inbox delivery. Existing queued messages can continue retrying. If email is later needed, start with an optional digest and dashboard-only recorder alerts. The defaults allow five submissions per rolling hour and ten per rolling day, reserving one in each for Critical. A submission may have up to five recipients. Tests, reminders, failures and the bundled security summary share these limits. The defaults impose a 60-minute per-signal minimum, six-hour reminders, three failures before a one-hour pause and 30-day transport history. Suppressed events are counted in history and eligible digest summaries, never replayed as a queue.

### Rollback

Disable monitor mail first. Verify both legacy options with `wp option get olama_ops_mail` and `wp option get olama_ops_daily` (zero or missing). Restore the previous plugin directory from the backup. The additional table and options can stay for a forward upgrade. Do not restore a live LMS database over newer student work. Older code lacks the shared budget and can send separate security alerts. Remove only the new CloudPanel job if reverting the scheduler, after verifying the former runner works. Recheck the next scheduled tick and new mail activity.

## Simple History evidence

In Security Monitor → Incidents, select a local time or follow the link from a case. The optional integration queries Simple History on demand for the surrounding hour. Each page displays up to 100 retained sign-in, user, role and plugin events. Recorded actor and target IDs have different meanings. An unknown actor on a failed login is expected. For incident response preserve the original logs independently before they expire.

The viewer requires monitor access, manage_options and permission to view Simple History. The connector targets the Simple History 5.38.0 Log_Query API. It never installs plugins, modifies source events or copies them into the findings database. This evidence supplements existing detections and does not trigger new alerts. The JSON simple_history section returns up to 100 of the most recent matching events in the export period. Check status and more for availability and pagination. The shared report includes only event times and kinds. Private exports include numeric references, plugin slugs and administrator role changes where recorded.

## Reviewing a suspected compromise

After upgrading, let a scheduled scan complete or run a Foundation Scan. Open Security Monitor → Overview for the most recent unresolved incident and Incidents for the last ten active timelines and the review queue. Authorization, containment and resolution remain manual. No credentials are changed and no files are moved. Retain independent logs and backups.

A case opens when a ten-minute window contains two different types of risk among plugin installation or discovery, privilege or visibility changes, and a critical MU plugin finding. A newly observed privileged login followed by a plugin install under the same identity also qualifies. Signals in the following ten minutes appear as context. Times are site-local first observations and may reflect one inventory scan or legitimate maintenance. They cannot establish who performed a change. Repeated observation counts are distinct from login attempts. Correlation uses up to 2,000 recent signals in 90 days, links up to 40 records per case and reuses existing critical email delivery through WP-Cron. Older retained findings can generate a new review on upgrade. No historical Simple History log is imported.

Access shows observed privileged sign-ins, failures and password changes for 30 days. Five failures in a calendar minute raise a warning at High severity. Two-Factor enrollment uses the Two-Factor plugin provider API when available. Verify enforcement separately. The visibility check compares database candidates against a WordPress query. Filters limited to a particular admin screen can escape this check. Verify against an independent inventory. Completed scans compare up to 250 recently observed plugin, account and MU findings against prior presence. An item must first be seen absent or without privilege for a return alert. A clean observation never closes a case.

Use the Performance Monitor diagnostic JSON for sharing after review. Its security_review section excludes account and object identifiers. The administrator-only Private security JSON includes numeric actor IDs, object names, recorded hashes and account counts. Protect this file as incident evidence. Both include current checks and up to 100 recent incident summaries across all dates, separate from the selected signal period. Login failures are grouped per privileged account per minute. Neither report is a complete forensic archive.

Known cleanup files are recognized by exact digest. The LoginPress hint checks bounded complete files with an exit header and structured records. Verify the producer before approving any hash. No new baseline is required. A WordPress monitor cannot guarantee detection when WordPress itself is compromised.


## Security review

Security Monitor prioritizes the first 250 open or acknowledged findings by severity and review task. Each group gives a first check, escalation guidance and closure evidence. Observations include repeat scans. Acknowledgment and resolution are workflow labels and never modify a file or an account. Resolving an unchanged condition can lead to a reopened finding. Do not replace the baseline to dismiss unreviewed differences.

Performance Monitor displays a separate security assessment for users with Security Monitor permission. The most urgent security finding can cap the overall score without changing the traffic assessment. The report includes grouped guidance without the object keys. Each WordPress installation uses its own snapshot path by default. Configure an independent PHP-FPM sampler for each pool. A shared zone snapshot covers the whole Cloudflare zone.


## Administrator guide

Open Overview first. It shows a five-minute assessment, three priority actions and a 24-hour summary. Expand technical measurements to start a capture. Reports opens the Action Center, followed by Incidents, Daily reviews, Compare and Technical report. The 1.6.0 collectors remain compatible. Existing recording preferences and log schema are preserved.

The score is a heuristic. Exams account for 30 points, website for 20, server and database for 15 each, traffic and monitoring for 10 each. The strongest finding per category deducts 25%, 65% or 100% of its weight for watch, high or critical severity. The worst finding also caps the result at 89, 74 or 49. Coverage measures the sum of areas with usable observations. It does not estimate uptime or statistical certainty. Scoring requires 70% evidence coverage, a current recorder and observed requests. Security counts are shown only with the Security Monitor capability. Unknown and idle areas require verification.

Alerts retain their first observation through confirmation, acknowledgement and recovery. Three consecutive adverse checks confirm a normal alert. Critical observations confirm immediately. Recovery requires ten minutes of relevant healthy observations by default. Missing measurements interrupt recovery. Live evidence is available during confirmation. Manual resolution cannot hide fresh observations. Always verify individual failed exam attempts separately. The Action Center retains 150 recent events. The Notifications tab holds the separate transport log. Use independent uptime checks for outages that prevent WordPress from running.

Daily reviews cover the preceding 24 hours. They run once per site date on the first scheduled check at or after 18:00 by default. Adjust the time under Settings → Notifications. The email digest requires both the master email switch and digest opt-in. The latest 30 reviews are retained. Application trends retain 1,344 quarter hours for week-over-week comparisons. Cloudflare retains 672 polls. Comparisons require at least 75% time coverage, 20 requests on both sides, similar background mix and traffic volumes within a factor of two.

Overview and Reports offer Download full diagnostic report. Choose a rolling period, site-local calendar day or custom inclusive dates. The JSON separates live readings from historical evidence. Counts reflect retention and sampling. Only whole recorded summary buckets are used. The newest 5,000 redacted request rows, 2,000 profiles, 100 anonymous exam groups, 20 incident contexts and 60 checks are upper bounds. The report excludes request paths, source fingerprints, user IDs, SQL text and free-text markers. Operational metrics are still sensitive. The legacy request log export is separate and contains more identifying details.

### Optional AI review

Disabled by default. To enable, configure OLAMA_REVIEW_KEY and OLAMA_REVIEW_MODEL as PHP constants from private environment variables before WordPress loads. Choose a model with Responses API access. Never put a key in this repository. An administrator with monitor access can inspect the aggregate fields under Reports → Action Center, consent and request a single review. The request sends refreshed summary counts, timings, severity codes and comparison metrics to OpenAI with store set to false. API charges and provider data policies apply. No automatic requests, stored responses or model-driven actions are enabled. See [OpenAI quickstart](https://developers.openai.com/api/docs/quickstart).



## 1.6.0 on olama.online

The GitHub workflow installs the WordPress files on pushes to main. It does not install system services. Never store a token in the plugin checkout. The workflow replaces local changes there. Open the monitor after deployment to confirm the schema upgrade. Enable background monitoring in Settings to collect history between captures. Verify the recorder timestamp advances, especially if Cloudflare country restrictions affect loopback cron.

### Contabo setup

For the Ubuntu host with PHP 8.4 pool olama, local FastCGI 19001, status path /status and group olama, install python3-psutil and libfcgi-bin. Review the installer before running it. Copy the three files from a trusted release to a new root-owned directory outside the web root. These commands check the 1.6.0 LF files deployed by Actions against the reviewed collector digest.

```bash
(
set -eu
src=/home/olama/htdocs/olama.online/wp-content/plugins/olama-performance-monitor/collector
work=$(mktemp -d /root/olama-setup.XXXXXX)
cd "$work"
cp "$src"/{install.sh,olama_host.py,olama_edge.py} .
test "$(cat install.sh olama_host.py olama_edge.py | sha256sum | cut -d' ' -f1)" = 9f71ddce980126152c47f01a638e8277f84419f97dd51f6c7e2c862e11c6542b || { echo 'Version mismatch'; exit 1; }
bash install.sh
)
```

The installer starts an independent sampler. The optional Cloudflare step takes the zone ID and a zone-scoped Analytics Read token via hidden token prompt. Press Enter at the zone prompt for host-only setup. This skips changing an existing timer. The service reads credentials from /etc/olama-monitor/edge.env, outside the site. Rerun the reviewed installer when rotating credentials or changing collectors. Cloudflare GraphQL polls every quarter hour with a five-minute delay. Check [plan availability](https://developers.cloudflare.com/analytics/graphql-api/limits/). The collector uses individual sampled firewall events and aggregated HTTP request groups.

Verify with systemctl is-active olama-host.service olama-edge.timer and with the Server health and Cloudflare tabs. A successful one-shot edge service goes inactive between polls. If PHP reports missing metrics, verify that the olama group can read /var/lib/olama/olama.online/host.json and edge.json, and check PHP open_basedir. Prefer narrowly granting read access to that directory. OLAMA_METRICS_FILE and OLAMA_EDGE_FILE override the paths. Never publish the files under the document root. For rollback disable the timer and collector with systemctl disable --now olama-edge.timer olama-host.service, revoke the token, and restore the previous plugin release and matching database backup. The services are independent of WordPress deactivation.

### How to use the new views

* Settings controls background sampling and incident thresholds. Exam writes, exam AJAX actions, login, XML-RPC, 404 and server error rows bypass ordinary sampling. These rows still count toward the retention limit. Increase row capacity for high-volume sites. Source identifiers use salted hashes of the server client IP. Configure trusted real IP handling at the origin. Only enable the olama_trusted_edge filter when the connection is independently verified as Cloudflare and forwarding headers are sanitized. Otherwise country remains empty and a proxy may group visitors as one source.
* Incidents evaluate rolling counts on retained rows across cron boundaries. Counts are lower bounds under sampling. Login and XML-RPC grouping is capped at 10,000 source-second pairs per check. A failed exam write schedules an expedited check. Timing and email depend on cron. Evidence covers available rows within 60 seconds of first detection and fills on later checks. Gaps and missing measurements are possible. An overlap is a lead for investigation.
* On Database, start at 1 percent SQL sampling for a short diagnostic. SAVEQUERIES is enabled only if undefined for a selected request. Timing can miss early bootstrap queries. WordPress keeps SQL in memory during profiling. The monitor persists counters and plugin slugs only. Redis status depends on the cache drop-in. Check the logger preparation median on Server health. A sub-2 ms production overhead has not been measured.
* Compare records manual markers at current time and automatic plugin changes on admin visits. Retention is 1,344 quarter-hour buckets for application summaries and 672 Cloudflare polls. Data starts after setup. Allow a full interval on either side and compare coverage, request volume and sampling mix. Zone analytics include other proxied hosts. Cloudflare numbers are estimates. Cache hits and origin responses may not add up to total traffic.
* Host metrics use one-second CPU and swap samples every five seconds. Short spikes can be missed. Pool status requests may themselves use a worker. MySQL readings are collected at the WordPress recorder interval. Run python3 tests/collectors.py with psutil installed to test simulated edge and FastCGI responses.

## Rollout

1. Back up the site and use staging first. Install the monitor ZIP and open Olama Tools → Performance Monitor as an administrator before peak traffic. Activation, admin setup or cron initializes storage. WordPress repairs a missing one-minute event on init. Confirm the overview opens and the database migration succeeds.
2. Install the matching Exam Engine 1.3.0 ZIP between exams. Deploy its PHP and JS together, purge cached assets and reopen student sessions. An older server ignores the new final snapshot. Never serve the new JavaScript against older PHP. Roll the pair back together if needed.
3. Run a short full capture with test accounts. Verify that an idle tab skips saves, then check a changed save, final submission, grading, essay answers, timeout, duplicate click and a disconnected client. Test concurrent students in staging before increasing usage.
4. Enable background recording in General. Keep monitoring mail disabled until explicitly needed. Stop capture ends full logging only. Background mode records exam requests, login and XML-RPC paths, 404s, 5xx and about one in ten other requests, reduced to one in a hundred for two minutes after a detected incident. Full captures continue recording all requests except live polling. Compare sampled data cautiously.
5. Keep WP-Cron running at least once per minute with a reliable external scheduler where available. Cron can be delayed if workers stall. Row retention is a target with up to 5,000 old rows removed per run. Choose enough capacity for the desired window. At 100 requests per second, five minutes can require 30,000 rows.

## Exam rollout checks

- Open an administrator page between exams to finish the database update. Confirm the attempts table includes save_token, grade_due and the idx_grade_due index. Check GET_LOCK and RELEASE_LOCK on the WordPress database connection. Test opening the same account twice and changing an answer in both tabs. The outdated tab should report a conflict.
- Check that olama_exam_close_expired runs every minute. A submitted row with grade_due set is awaiting automatic grading. The first recovery is due after two minutes. Each run claims up to ten attempts. A pending essay result with grade_due cleared is awaiting manual review. Before rolling back, check for outstanding recovery work.
- During a capture compare retained saves per attempt, P95 and P99, queries per save, browser round trips and write failures for similar workloads. Idle students no longer send regular writes, so distinct writers undercount active students. The lock and deadlock differences cover the whole database server. The first window lacks a baseline. Short samples can make P99 equal the maximum.
- For staging query attribution, enable SAVEQUERIES for a short controlled test only. Compare startup, authorization and handler queries with representative plugins enabled. Stop profiling before load tests. The host sampler below provides CPU and RAM independently.
- Check for a pre-existing wp-content/grading_debug.log. Keep any required copy outside the web root with restricted access. Version 1.3.0 stops creating this file and leaves existing files untouched.
- Review legitimate XML-RPC clients and access logs with the host. If unused, deny the normalized XML-RPC path before PHP, including the observed repeated-slash URL. If required, limit excessive traffic at the edge while preserving known integrations. Verify normal family logins and exam writes after the change.

## Independent host sampler

The optional Python collector runs separately from PHP. Install Python 3 and psutil in a dedicated environment. Use a private directory outside the web root, writable by the collector and readable by the PHP service group. On Unix configure group inheritance for new files. Run the following under a supervised service account, substituting your paths.

```sh
python -m pip install psutil
python collector/olama_host.py /var/lib/olama/host.json
```

Add this to wp-config.php before WordPress loads.

```php
define('OLAMA_METRICS_FILE', '/var/lib/olama/host.json');
```

The file holds 360 samples at five-second intervals. It can be inspected independently during a WordPress outage. Values older than 90 seconds are unavailable on the dashboard. CPU, RAM and disk are as seen from the collector host. For PHP-FPM metrics, optionally specify --fpm-port and --fpm-path pointing to an existing local HTTP status endpoint returning FPM JSON. The denominator is current processes, not max_children. No public endpoint is required.

## Interpreting the data

The live view uses five minutes of retained rows. The technical report also includes older logs. Each cron check uses new observations since the previous check, capped at ten minutes. The recorder retains 60 windows and 20 incidents, including up to ten prior windows and the first and latest triggering windows. The evidence window requires ten minutes of healthy observations to close. Email is optional. A host reading can be absent even when the PHP dashboard works.

An exam attempt is counted only after the integrated engine reports an operation. No student answers are sent to the monitor. Attempt keys are pseudonymous. A submission error can include a grading error after a successful database write. Check attempt status before retrying. Earlier validation failures, browser crashes, failed requests that never reach PHP and outstanding unsaved answers are outside this signal. Browser counters arrive on the next write and can be incomplete. Exam IDs alone may overlap across exam types.

Autosave comparison uses at least three previous quiet windows of roughly one minute with similar attempt counts. Olama version changes are first observed during admin visits. Timing correlation alone cannot identify a cause. MySQL counters describe the database server. SQL profiling is opt-in and respected when SAVEQUERIES is already configured. Explicit false prevents profiling. Avoid enabling expensive tracing during exams. Logger preparation time excludes the insert. The independent collector does not capture database failures or send alerts on its own.

Raw logs can include paths, user IDs, masked network addresses, and browser information during full captures. New logs drop URL query strings. Historical rows may contain student identifiers. Limit access and review exports before sharing. Clearing raw logs leaves incident summaries and history intact.

## Optional job deferral

The protection button appears only after a site developer approves specific nonessential WP-Cron hooks through the olama_ops_deferrable_hooks filter. Return an array of exact hook names. Never include exam saves, security jobs, or essential operations. Deferral leaves events queued for up to one hour. Resume manually in Settings or allow automatic expiry. Test on staging. External schedulers that bypass the WordPress ready-job API are unaffected.

## Test harness

Run php tests/integration.php from the local checkout with WordPress core and the sibling exam engine available. Use only a disposable MariaDB database named opmtest on loopback port 43981. Set OLAMA_DISPOSABLE_DB=opmtest and OLAMA_TEST_PASSWORD for the test account. The script creates WordPress tables and changes test options. Optionally set OLAMA_REPLAY_FILE to a December 13 export including the scan and slow autosaves. No student records or fixture are packaged. Grading is stubbed. This is a functional test, not a concurrency benchmark.


## Login performance

The overview summarizes up to 2,000 login profiles over 48 hours. Typical and P95 times are milliseconds. Hourly, exam and network rows overlap. Unknown network classifications are excluded from school and external breakdowns. The display reports observed requests, not a count of unique people. No new database columns are needed. The login listener runs only during active capture or background recording. Missing samples are shown explicitly. Older profiles can lack network and overlap data. Restore the previous monitor checkout to roll back independently.
