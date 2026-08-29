# OLAMA Security Monitor 1.1 Test Plan

## Automated checks

1. Run `php -l` over every PHP source.
2. Run `git diff --check` and scan PHP for destructive remediation, shell execution, arbitrary URL fetching, missing nonce/capability gates, unsafe output, and request-body collection.
3. Verify original performance classes have no semantic changes.

## Migration and regression

On a copy of a 1.0.0 database, record performance table counts/options, activate 1.1.0, and verify they remain unchanged. Confirm four security tables, unique fingerprint, review fields, cursor fields, version option, quick schedule, and heartbeat. Issue concurrent first requests and confirm one safe migration result.

Regression-test performance start/stop, all durations, logging, analyzer, classifier, module rules, performance baseline, and exports. With performance logging off, confirm security observers still record events.

## Incident and integrity matrix

- Add the historical/headerless plugin, `nc-dropin.php`, contract, and domains; verify expected HIGH/CRITICAL classification.
- Test exact, changed, expired, and new Service Worker candidates.
- Enable registration, set a privileged default role, add a privileged user, and directly grant capabilities.
- Generate registrations at all four thresholds without account blocking.
- Add PHP in uploads, verify incremental discovery, approve exact path/hash, then change it.
- Change `wp-config.php`; change/remove security bootstrap files; add monitored symlinks.
- Repeat one fingerprint, resolve/reintroduce it, and test concurrent duplicate insertion and escalation cooldown bypass.
- Place an IOC after a chunk boundary and verify streamed detection or an explicit TRUNCATED result.

## Scheduler and security review

Test WP-Cron, `DISABLE_WP_CRON`, schedule self-healing, paused scans with continuing heartbeat, stale heartbeat, overlap rejection, stale locks, continuation, interval changes, timeout, and permission failures.

Attempt non-admin access and every POST without a valid nonce. Insert HTML into displayable fields. Try traversal/absolute paths. Confirm escaped output, no arbitrary-path/URL interface, no secrets in mail, no executed scanned code, and no followed symlinks.

## Deployment gate

Run in staging with a production-sized uploads tree and real mail/cron configuration. Record timings, memory, false positives, table growth, migration concurrency, and results before production deployment.
