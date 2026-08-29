# OLAMA Security Monitor 1.1 Architecture

## Lifecycle

The unchanged performance bootstrap runs at `plugins_loaded` priority 1. The independent security bootstrap starts at priority 2, completes a locked/versioned migration, then registers observers, scheduling, notifications, and UI. Security never reads the performance logger's enabled state.

Activation separately invokes the performance activator and security migration/scheduler. Later requests self-heal missing schema versions and schedules.

## Components

- Installer: schema, settings, atomic migration lock, unreviewed reference, conditional uninstall.
- Events: unique normalized SHA256 fingerprints, race-safe deduplication, reopening, bounded/redacted evidence, transitions.
- Observer/User/Plugin monitors: targeted WordPress hooks, capability privilege policy, recognized and filesystem inventories.
- File/Service Worker/IOC monitors: critical paths, MU/drop-ins, self-integrity, symlink rejection, incremental uploads, static worker heuristics, literal IOC streaming.
- Scanner/Scheduler/Health: scan lifecycle, per-type locks, deadlines, persisted cursor, self-healing schedules, independent heartbeat, retention.
- Notifier: queued critical email with cooldown and recurrence/escalation bypass.
- Baseline/Admin: explicit trusted snapshots, individual upload approval, four capability/nonce-protected tabs.

## Data

`olama_security_events` stores deduplicated findings; `fingerprint` is unique. `olama_security_baselines` and `olama_security_baseline_items` store trusted snapshots and review metadata. The installation reference is a separate unreviewed option. `olama_security_scans` stores phase, cursor, counts, request ID, status, summary, and failures.

## Trust and safety

Installation state is evidence only. Known IOCs alert immediately. New privileged users, MU plugins, post-capture executable uploads, and changed approved Service Workers are critical. Unreviewed structure is normally HIGH. Operational failure is WARNING and never described as confirmed malware.

Normal requests only register hooks or do targeted work after relevant mutations. Recursive uploads traversal is scheduled/manual queue work with entry/time limits, persisted cursors, non-executing hashes, and strict symlink rejection. Paths are relative to known WordPress roots.

## Extension hooks

- `olama_security_privileged_capabilities`
- `olama_security_capability`
- `olama_security_critical_event`
- `olama_security_scan_completed`
- `olama_security_baseline_updated`

No unauthenticated status endpoint exists in 1.1.0.
