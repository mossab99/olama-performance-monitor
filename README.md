# Olama Performance Monitor

## 2.2.0-beta.2

Monitor mail starts disabled, including upgrades. Open Settings → Notifications for recorder diagnostics, signal policies, rolling limits, digest preview and transport history. See [deployment and rollback](OPERATIONS.md#recorder-and-notification-update).

## 2.2.0-beta.1

Overview includes sampled sign-in timing and outcomes when Olama Login supplies metrics. See OPERATIONS.md for coverage and rollback.

See [2.1.1 setup and incident monitoring](OPERATIONS.md) for deployment, exam integration, sampling and host collector configuration.

Production WordPress diagnostics with two independent subsystems: the existing opt-in Performance Monitor and the always-observing OLAMA Security Monitor foundation.

## Performance Monitor

- Off by default; administrators can run 5, 15, or 30 minute diagnostic windows.
- Preserves the existing logger, analyzer, classifier, baseline, module rules, and CSV/JSON exports.
- Open at **Olama Tools > Performance Monitor**.

### PHP CPU by Capture

Start a diagnostic and open **PHP CPU by Capture** in the Technical report tab. This section ranks request owners and actions by total PHP CPU. Select a previous capture while its rows are still retained. Fast requests are included during a capture, so repeated background requests count toward the totals.

CPU measures the worker's user and system time from monitor initialization to shutdown recording. AJAX hooks, matched REST routes, and plugin admin pages are assigned to a callback owner when one can be identified. Totals include shared WordPress work during the request. Unresolved requests and shared WP-Cron runs appear as unattributed. MySQL CPU is outside this measurement.

CSV and JSON rows include `capture_id`, `php_cpu_us` (microseconds), `request_owner`, and `request_action`. Pre-upgrade rows remain available and have no CPU measurement. Captures use the existing log retention setting.

## OLAMA Security Monitor 1.1.0

The security foundation provides detection, integrity monitoring, change monitoring, early warning, and auditability. It is not antivirus software and cannot guarantee breach prevention or remove malware.

Core observers remain active even when performance logging is off or scheduled security scans are paused. They watch important plugin, user, role, direct capability, registration, and option changes. Scheduled scans compare privileged users, plugin inventories, MU plugins, drop-ins, critical files, uploads executables, Service Workers, and the monitor's own files.

The first observed state is **UNREVIEWED**, not trusted. Until an administrator reviews a Foundation Scan and creates a trusted baseline, status remains **UNKNOWN**. Existing executable uploads are never bulk-approved; approve a reviewed file individually by relative path and SHA256.

Open at **Olama Tools > Security Monitor**. Access defaults to `manage_options` and is filterable with `olama_security_capability`.

### Scheduling, privacy, and alerts

- Quick scan and independent heartbeat: every five minutes by default.
- The heartbeat continues while scans are intentionally paused.
- Uploads traversal is incremental, bounded, resumable, and never follows symlinks.
- Stale heartbeat or `DISABLE_WP_CRON` produces an operational warning, not a malware claim.
- Critical findings share one scheduled security summary and the monitor mail budget. The security cooldown is an additional minimum. Individual findings remain in the security log.
- Evidence excludes request bodies, passwords, cookies, nonces, authorization headers, and credentials. IPs are masked by default.

For production, use a real server scheduler for `wp-cron.php` when traffic-driven WP-Cron is disabled. The plugin does not configure server cron.

### Service Workers

Root JavaScript is inspected statically; JavaScript is never executed. `/nochain-sw.js` is recognized as the temporary cleanup worker only at SHA256 `c5552332196f115a5bfd65a42952cc13779bc5d54d87e5f17ef59034b740b507`; review is required after 2026-09-30 in the WordPress timezone.

### Limitations

WordPress cannot provide root, host, firewall, Cloudflare, DNS, or external-watchdog visibility. A filesystem-privileged attacker may tamper with this monitor. Version 1.1.0 does not scan core checksums, complete plugin/theme trees, database content, public HTML, external domains, or sitemaps.

## Data removal

Uninstall preserves all data by default. To remove both subsystems' tables, options, locks, and schedules, define:

```php
define('OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL', true);
```

See `SECURITY-MONITOR-ARCHITECTURE.md`, `SECURITY-MONITOR-1.1-TEST-PLAN.md`, and `SECURITY-MONITOR-1.1-IMPLEMENTATION-REPORT.md`.
