# Ruby DevOps Toolkit

Small, self-contained Ruby scripts for Linux and Windows sysadmin/DevOps tasks â most use
only the Ruby standard library, no gems required. Each one was written to be read end-to-end
in a few minutes and dropped straight onto a box.

| Script | Platform | What it does |
| --- | --- | --- |
| [`perm-audit/perm_audit.rb`](perm-audit/) | Linux | Scans directory trees for world-writable paths missing the sticky bit and unexpected SUID/SGID binaries. |
| [`ntp-drift/ntp_drift.rb`](ntp-drift/) | Linux / macOS / Windows | Pure-Ruby SNTP client that checks clock drift against a fleet of NTP sources concurrently. |
| [`service-audit/service_audit.rb`](service-audit/) | Windows | Audits Windows services via WMI for the unquoted-service-path privilege-escalation bug and writable-binary-directory risk. |
| [`log-analyzer/log_analyzer.rb`](log-analyzer/) | Linux / macOS / Windows | Buckets a log file into time windows and flags spikes in error rate, with text/JSON output and cron-friendly exit codes. |
| [`registry-drift/registry_drift.rb`](registry-drift/) | Windows | Compares live or snapshotted Windows Registry values against a JSON security baseline and reports pass/drift/missing per key. |
| [`backup-rotate/backup_rotate.rb`](backup-rotate/) | Linux / macOS | Creates checksummed, gzip-compressed backups and enforces a retention policy so old archives get rotated out automatically. |
| [`prometheus-exporter/prometheus_exporter.rb`](prometheus-exporter/) | Linux (portable HTTP/registry layer) | Pure-Ruby Prometheus `/metrics` HTTP exporter built on TCPServer â no prometheus-client gem, no framework. |
| [`config-state-engine/config_state_engine.rb`](config-state-engine/) | Linux / macOS / Windows | A ~180-line idempotent, Chef/Puppet-style configuration engine: declare file/directory/line state, only touches disk on drift. |
| [`bitlocker-compliance-audit/bitlocker_compliance_audit.rb`](bitlocker-compliance-audit/) | Windows | Audits BitLocker drive-encryption compliance via WMI (`Win32_EncryptableVolume`), classifying gaps by severity. |
| [`tls-cert-expiry/tls_cert_expiry.rb`](tls-cert-expiry/) | Linux/macOS/Windows | Checks TLS certificate expiry across endpoints concurrently, with Nagios-style exit codes. |
| [`sudoers-audit/sudoers_audit.rb`](sudoers-audit/) | Linux | Read-only audit of sudoers and sudoers.d for NOPASSWD ALL, wildcards, shell escapes and bad permissions. |
| [`windows-firewall-audit/firewall_audit.rb`](windows-firewall-audit/) | Windows | Parses netsh advfirewall output to flag risky inbound allow rules and disabled profiles. |
| [`disk-usage-report/disk_usage_report.rb`](disk-usage-report) | Linux / macOS | Disk-usage reporting with top-N offenders and JSON-snapshot growth deltas between runs, with WARN/CRIT exit codes. |
| [`cron-audit/cron_audit.rb`](cron-audit) | Linux | Inventories every cron job, validates schedules, computes real next-run times, and flags missing/writable scripts and pipe-to-shell risks. |
| [`eventlog-triage/eventlog_triage.rb`](eventlog-triage) | Windows | Triages System + Security event logs via WMI (`Win32_NTLogEvent`): crashes, lockouts, failed-logon bursts, new-service installs. |
| [`user-account-audit/user_account_audit.rb`](user-account-audit/) | Linux | Audits local user accounts via /etc/passwd and /etc/shadow for duplicate root UIDs, empty password hashes, and other account-hygiene risks. |
| [`api-health-check/api_health_check.rb`](api-health-check/) | Linux / macOS / Windows | Concurrent Net::HTTP endpoint health checker with retry/backoff and healthy/degraded/down reporting, no gems. |
| [`scheduled-task-audit/scheduled_task_audit.rb`](scheduled-task-audit/) | Windows | Audits Task Scheduler via WIN32OLE/Schedule.Service for unquoted action paths, writable-directory hijacks, and privileged tasks in untrusted locations. |
| [`cert-expiry-check/cert_expiry_check.rb`](cert-expiry-check/) | Linux / macOS / Windows | Fleet TLS certificate expiry auditor: connects to each host:port over TLS (SNI) concurrently and reports days-to-expiry with Nagios-style exit codes. |
| [`proc-watchdog/proc_watchdog.rb`](proc-watchdog/) | Linux | Process watchdog on `/proc`: per-pattern CPU/RSS/uptime plus crash-loop detection via a PID state file (RUNNING/RESTARTED/MISSING). |
| [`proc-monitor/proc_monitor.rb`](proc-monitor/) | Linux | Lightweight process & resource monitor built on `/proc` â RSS, CPU%, state, and liveness checks with WARN/CRIT thresholds and cron-friendly exit codes. |
| [`disk-usage-report/disk_usage_report.rb`](disk-usage-report/) | Linux / macOS | Walks a directory tree to find the biggest space consumers, flags stale cleanup candidates by age/pattern, and threshold-checks `df` output for paging. |
| [`powershell-bridge/powershell_bridge.rb`](powershell-bridge/) | Windows | Drives `powershell.exe` from Ruby via `Open3` + `ConvertTo-Json`, adding retry/timeout/error handling for service, disk, and event-log admin tasks. |
| [`systemd-watchdog/systemd_watchdog.rb`](systemd-watchdog/) | Linux | Watches systemd units and classifies OK/WARN/CRIT, with optional rate-limited auto-restart for failed units. |
| [`ssh-fleet-runner/ssh_fleet_runner.rb`](ssh-fleet-runner/) | Linux (control host) | Runs one command across a fleet of hosts over a bounded thread pool via the system `ssh` binary, with per-host timeout and retry. |
| [`eventlog-monitor/eventlog_monitor.rb`](eventlog-monitor/) | Windows | Polls the Windows Event Log via WMI for new Error/Warning/Audit-Failure events since the last run, with persisted state between runs. |
| [`dns-resolver-checker/dns_resolver_checker.rb`](dns-resolver-checker/) | Linux / macOS / Windows | Cross-checks DNS records across multiple resolvers concurrently and flags drift, missing records, and resolver failures. |
| [`sudoers-audit/sudoers_audit.rb`](sudoers-audit/) | Linux | Parses /etc/sudoers (including #include/#includedir) and flags privilege-escalation risks like NOPASSWD wildcards and ALL=(ALL) grants. |
| [`winpolicy-audit/winpolicy_audit.rb`](winpolicy-audit/) | Windows | Audits Windows password and account lockout policy via `net accounts` against a configurable security baseline. |
| [`firewall-drift-audit/firewall_drift_audit.rb`](firewall-drift-audit/) | Linux | Parses `iptables-save` output and flags drift against a JSON baseline â default policies flipped to ACCEPT, ports opened wider than allowed, and baseline ports that quietly disappeared. |
| [`docker-health-audit/docker_health_audit.rb`](docker-health-audit/) | Linux (Docker host) | Talks directly to the Docker Engine API over its Unix socket or TCP to flag crash-looping containers, `--privileged` containers, and containers that bind-mount the Docker socket. |
| [`repo-governance-audit/repo_governance_audit.rb`](repo-governance-audit/) | Cross-platform (GitHub REST API) | Audits GitHub repos for missing branch protection, allowed force-pushes, unenforced PR review, and disabled Dependabot vulnerability alerts. |
| [`cert-expiry-monitor/cert_expiry_monitor.rb`](cert-expiry-monitor/) | Linux / macOS / Windows | Concurrent, dependency-free TLS certificate expiry monitor -- connects to a live host:port and checks the leaf certificate the server actually presents. |
| [`cron-job-manager/cron_job_manager.rb`](cron-job-manager/) | Linux / macOS | Safely adds, updates, and removes tagged crontab entries with schedule validation, leaving unrelated entries untouched. |
| [`windows-update-audit/windows_update_audit.rb`](windows-update-audit/) | Windows | Audits Windows Update compliance via the Update Agent COM API and WMI -- pending-update severity, reboot state, and patch staleness. |
| [`log-rotate-manager/log_rotate.rb`](log-rotate-manager/) | Linux / macOS / Windows | Dependency-free reimplementation of logrotate's core mechanics -- size/age-triggered rotation, gzip compression, retention enforcement, and post-rotate hooks via the copytruncate strategy. |
| [`windows-firewall-audit/win_firewall_audit.rb`](windows-firewall-audit/) | Windows | Audits Windows Defender Firewall rules via WMI (`MSFT_NetFirewallRule`) for inbound-allow-any-any exposure on the Public profile and `EdgeTraversalPolicy=Allow` NAT bypasses. |
| [`ssh-key-audit/ssh_key_audit.rb`](ssh-key-audit/) | Linux / macOS | Parses `authorized_keys` files against the real sshd wire format to flag weak/DSA keys, unrestricted service accounts, bad permissions, and keys shared across multiple accounts. |
| [`backup-verify/backup_verify.rb`](backup-verify/) | Linux / macOS | Creates a tar.gz backup and restore-tests it in the same run by extracting into a scratch dir and diffing SHA-256 hashes, so a corrupt backup fails loudly instead of silently. |
| [`file-integrity-monitor/file_integrity_monitor.rb`](file-integrity-monitor/) | Linux / macOS | Baselines SHA-256 + size + mtime + permission bits for watched paths and diffs on demand, reporting added/removed/content-changed/permissions-changed files â cron-friendly, no daemon. |
| [`local-admin-audit/local_admin_audit.rb`](local-admin-audit/) | Windows | Audits local Administrators group membership across a host fleet via WMI against a YAML allow-list, flagging unauthorized and missing members; ships with a stub-based test harness. |
| [`alert-notifier/alert_notifier.rb`](alert-notifier/) | Linux / macOS / Windows | De-duplicated, rate-limited Slack/webhook alerting with automatic retry/backoff, usable as a CLI or a library. |
| [`winservice-manager/winservice_manager.rb`](winservice-manager/) | Windows | Declarative Windows service reconciliation via WMI: brings running state and startup type in line with a YAML spec. |
| [`git-branch-hygiene/git_branch_hygiene.rb`](git-branch-hygiene/) | Linux / macOS / Windows | Audits and safely prunes stale or merged local git branches across a fleet of repos, with a force-confirm safety rail. |
| [`cert-store-audit/cert_store_audit.rb`](cert-store-audit/) | Linux / macOS / Windows | Audits certificate and private-key files on disk (not just what a server presents live) for expiry, weak RSA keys, self-signed certs, world-readable keys, and cert/key mismatches. |
| [`mem-pressure-monitor/mem_pressure_monitor.rb`](mem-pressure-monitor/) | Linux | Reports real memory pressure from `/proc/meminfo`, swap, kernel PSI, and OOM-killer log scanning -- not just "percent used." |
| [`ntfs-acl-audit/ntfs_acl_audit.rb`](ntfs-acl-audit/) | Windows | Audits NTFS folder/file permissions via `icacls.exe` and flags grants of Modify/Write/FullControl to broad identities like `Everyone`. |
| [`listening-port-audit/port_audit.rb`](listening-port-audit/) | Linux | Compares every listening TCP/UDP socket against a YAML baseline, flagging unauthorised listeners and services bound world-wide that should be loopback-only. Falls back to parsing `/proc/net` when `ss` is absent. |
| [`sysctl-hardening-audit/sysctl_audit.rb`](sysctl-hardening-audit/) | Linux | Audits kernel parameters straight from `/proc/sys` against a declarative hardening policy, produces a severity-weighted score, and writes a reviewable `/etc/sysctl.d/` drop-in containing only the fixes needed. |
| [`smb-share-audit/smb_share_audit.rb`](smb-share-audit/) | Windows | Enumerates SMB shares via WMI and decodes the share-level DACL, flagging broad trustees with write/full control, drive-root shares, and dangling share definitions. Includes a fixture-based `--self-test` that runs off-Windows. |
| [`env-secret-scanner/secret_scan.rb`](env-secret-scanner/) | Linux / Windows | Scans a config tree for hardcoded credentials (AWS keys, PEM private keys, Slack tokens, DB passwords) using pattern matching plus Shannon entropy, with placeholder suppression and a fingerprint-based allowlist. Exits non-zero so it can gate CI. |
| [`kernel-module-audit/module_audit.rb`](kernel-module-audit/) | Linux | Audits loaded kernel modules from `/proc/modules`, `/sys/module/*` and `/proc/sys/kernel/tainted` â attributes kernel taint to specific modules, flags CIS-blacklisted modules, and diffs against an approved baseline. A `--root` switch audits captured snapshots. |
| [`win-autorun-audit/autorun_audit.rb`](win-autorun-audit/) | Windows | Inventories and risk-scores every autorun entry â `Run`/`RunOnce` keys in both 32- and 64-bit registry views, Startup folders, and WMI `Win32_StartupCommand` â then diffs against a saved baseline. Ships a fixture-driven `--self-test` that runs off-Windows. |
| [`package-drift-audit/package_drift_audit.rb`](package-drift-audit) | Linux | Audits installed dpkg/rpm packages against an approved manifest and reports MISSING / UNEXPECTED / VERSION drift, with cron-friendly exit codes. |
| [`fd-leak-monitor/fd_leak_monitor.rb`](fd-leak-monitor) | Linux / macOS | Finds processes leaking file descriptors by reading /proc, ranks each by percent of its own RLIMIT_NOFILE, and breaks usage down by descriptor kind. |
| [`defender-status-audit/defender_status_audit.rb`](defender-status-audit) | Windows | Audits Microsoft Defender health via Get-MpComputerStatus (WMI) â real-time protection, signature age, tamper protection â with a stub test harness. |
| [`inode-usage-monitor/inode_usage_monitor.rb`](inode-usage-monitor/) | Linux | Reports inode usage per filesystem, alerts on thresholds, and hunts the directories hoarding files (catches inode exhaustion `df -h` misses). |
| [`duplicate-file-finder/duplicate_file_finder.rb`](duplicate-file-finder/) | Linux / macOS / Windows | Finds byte-for-byte duplicate files via size-bucket + partial + full SHA-256 hashing and reports reclaimable space. |
| [`path-env-audit/path_env_audit.rb`](path-env-audit/) | Windows / Unix | Audits the PATH variable for privilege-escalation risks: a user-writable dir ahead of the system dirs, plus relative/duplicate/empty entries. |
| [`wtmp-login-report/wtmp_login_report.rb`](wtmp-login-report/) | Linux | Parses binary wtmp/btmp login records with String#unpack: sessions with durations, live logins, and failed-login burst (brute-force) detection. |
| [`unit-hardening-audit/unit_hardening_audit.rb`](unit-hardening-audit/) | Linux | Scores systemd service unit files 0-100 against a weighted sandboxing checklist (User=, ProtectSystem=, seccomp...) -- no running systemd required. |
| [`win-account-audit/win_account_audit.rb`](win-account-audit/) | Windows | Audits local user accounts via WMI: enabled Guest, blank-password logons, stale accounts, and unexpected Administrators members. |
| [`fstab-audit/fstab_audit.rb`](fstab-audit/) | Linux | Validates `/etc/fstab` against `/proc/mounts` and `/dev/disk/by-*`: duplicate mounts, unresolvable devices, missing hardening options, and reboot-breaking unmounted entries. |
| [`systemd-timer-audit/systemd_timer_audit.rb`](systemd-timer-audit/) | Linux | Audits systemd timers by parsing `systemctl list-timers`/`list-units`: failed timers, failed timer-driven services, and timers with no next elapse. |
| [`windows-software-inventory/windows_software_inventory.rb`](windows-software-inventory/) | Windows | Inventories installed software from the registry Uninstall keys (no `Win32_Product` self-repair) and flags watchlisted apps, missing publishers, and missing versions. |
| [`smart-disk-health/smart_disk_health.rb`](smart-disk-health/) | Linux | S.M.A.R.T. health report for every disk via `smartctl --json`: ATA failure-predictor attributes, NVMe health log, temperature thresholds, OK/WARN/CRIT verdict with exit codes. |
| [`oom-kill-report/oom_kill_report.rb`](oom-kill-report/) | Linux | Parses `journalctl -k` / `dmesg` for OOM-killer events and reports kills per process (RSS), per cgroup (memory limit hit), and a per-day timeline; JSON output for alerting. |
| [`win-reboot-pending/win_reboot_pending.rb`](win-reboot-pending/) | Windows | Checks seven registry indicators (CBS, Windows Update, PendingFileRenameOperations, computer rename, domain join, ConfigMgr, Update.exe) to answer whether a reboot is pending; exit-code deploy gate with a portable `--self-test`. |
| [`journald-error-digest/journald_error_digest.rb`](journald-error-digest/) | Linux | Collapses journalctl JSON output into a ranked, de-duplicated digest of distinct problems per unit (IPs/PIDs/paths normalised into signatures). |
| [`net-iface-monitor/net_iface_monitor.rb`](net-iface-monitor/) | Linux | Samples /proc/net/dev and reports per-NIC throughput plus error/drop deltas with Nagios-style OK/WARN/CRIT exit codes. |
| [`win-profile-cleanup/win_profile_cleanup.rb`](win-profile-cleanup/) | Windows | Audits Win32_UserProfile via WMI for stale and orphaned-SID profiles, reports reclaimable space, and deletes only behind --dry-run/--yes guards. |
| [`tcp-conn-monitor/tcp_conn_monitor.rb`](tcp-conn-monitor/) | Linux | Decodes /proc/net/tcp{,6} in pure Ruby to report TCP state counts, per-port hit counts and top remote peers, with TIME_WAIT / SYN_RECV / CLOSE_WAIT / noisy-peer thresholds and 0/1/2 exit codes. |
| [`stale-file-cleaner/stale_file_cleaner.rb`](stale-file-cleaner/) | Linux | YAML-policy stale-file cleanup (age, glob, min size, keep-newest, protect globs) with dangerous-root guard rails, an open-file check via /proc/*/fd, dry-run by default and optional empty-dir pruning. |
| [`win-rdp-hardening-audit/win_rdp_hardening_audit.rb`](win-rdp-hardening-audit/) | Windows | Grades RDP hardening from the registry (NLA, TLS security layer, encryption level, idle/disconnect timeouts, clipboard/drive redirection, firewall rule scope) honouring Group Policy precedence; JSON fixtures let it run on Linux/CI. |
| [`mdstat-raid-monitor/mdstat_raid_monitor.rb`](mdstat-raid-monitor/) | Linux | Parses /proc/mdstat (no root, no mdadm) to report degraded/inactive md arrays, failed and spare members, and resync/recovery/check progress with ETA; Nagios-style exit codes, --json and --quiet for cron. |
| [`hosts-file-manager/hosts_file_manager.rb`](hosts-file-manager/) | Linux / macOS / Windows | Idempotent hosts-file management: add/remove/list plus declarative apply/verify from YAML, marker-tagged managed lines only, diff preview, --dry-run, timestamped backup and atomic temp-file rename on /etc/hosts or drivers\etc\hosts. |
| [`win-vss-snapshot-audit/win_vss_snapshot_audit.rb`](win-vss-snapshot-audit/) | Windows | Audits Volume Shadow Copies via WMI (Win32_ShadowCopy / Win32_ShadowStorage): snapshot age per volume, required-volume coverage, shadow storage % of cap with warn/crit thresholds; --fixture mode runs on Linux/CI. |
| [`swap-hog-report/swap_hog_report.rb`](swap-hog-report/) | Linux | Ranks processes by VmSwap from /proc/<pid>/status with system-wide totals from /proc/meminfo and /proc/swaps, top-N share analysis, --json, --root fixture mode and Nagios-style exit codes (0/1/2/3). |
| [`stale-mount-detector/stale_mount_detector.rb`](stale-mount-detector/) | Linux | Probes NFS/CIFS/SSHFS/GlusterFS/CephFS mounts from /proc/mounts in per-mount threads with a hard Thread#join timeout so hung mounts report HUNG instead of hanging the checker; maps ESTALE/ENOENT/EIO to STALE/HUNG, --json, --types/--all, exit codes. |
| [`win-firmware-inventory/win_firmware_inventory.rb`](win-firmware-inventory/) | Windows | BIOS version/age, TPM presence/spec/activation, Secure Boot registry state, DIMM slots, disks and serials via WMI (win32ole) + Win32::Registry; grades FAIL/WARN/INFO with exit codes, --json, --csv fleet rows, and a --mock JSON source for testing anywhere. |
| [`nfs-exports-audit/nfs_exports_audit.rb`](nfs-exports-audit/) | Linux | Audits /etc/exports (+ exports.d) and the live `exportfs -v` table for no_root_squash, insecure, world/broad exports, sensitive paths, async and nested-wider exports; exit 0/1/2. |
| [`orphan-file-audit/orphan_file_audit.rb`](orphan-file-audit/) | Linux | Finds files owned by deleted users/groups (CIS 6.1.11/6.1.12) via a pure-Ruby walker or captured `find -printf` output, ranks them by risk and prints the `chown` remediation. |
| [`win-nameres-audit/win_nameres_audit.rb`](win-nameres-audit/) | Windows | Audits LLMNR, NetBIOS over TCP/IP (per adapter via WMI), mDNS, WPAD, SMB1 and SMB signing — the Responder/ntlmrelayx attack surface — with PASS/FAIL and the exact fix per check. |
| [`mac-posture-audit/mac_posture_audit.rb`](mac-posture-audit/) | Linux | Audits the Mandatory Access Control posture (AppArmor/SELinux) and correlates process labels with listening sockets to find network-facing daemons running unconfined. |
| [`elf-rpath-audit/elf_hardening_audit.rb`](elf-rpath-audit/) | Linux | Pure-Ruby ELF parser that flags hijackable RPATH/RUNPATH entries (relative, world-writable, missing) and missing hardening — RELRO, PIE, exec stack — with severity scaled by SUID. |
| [`win-print-spooler-audit/win_print_spooler_audit.rb`](win-print-spooler-audit/) | Windows | Audits the Print Spooler attack surface via WMI and the registry: PrintNightmare/Point-and-Print policies, spooler role, FILE: ports and sideloaded drivers. |
| [`cgroup-resource-audit/cgroup_resource_audit.rb`](cgroup-resource-audit/) | Linux | Audits systemd unit resource limits and live headroom straight from cgroup v2 — in-cgroup OOM kills, memory caps near the wall, CPU throttling, task-limit exhaustion and PSI stalls. |
| [`ca-trust-store-audit/ca_trust_store_audit.rb`](ca-trust-store-audit/) | Linux / macOS | Audits the system CA trust store for expired or weak anchors, leaf certificates installed as anchors, and every root added locally rather than shipped by the distribution. |
| [`win-driver-signing-audit/win_driver_signing_audit.rb`](win-driver-signing-audit/) | Windows | Audits installed kernel-mode drivers over WMI for signing status, age, provenance and file location, with a BYOVD blocklist check and an offline fixture mode. |
| [`auditd-rules-audit/auditd_rules_audit.rb`](auditd-rules-audit/) | Linux | Parses auditd rule files, cuts the list at the `-e 2` immutable flag so dead rules stop counting toward coverage, and reports gaps against ten baseline control objectives. |
| [`lvm-capacity-report/lvm_capacity_report.rb`](lvm-capacity-report/) | Linux | Reports LVM volume-group free space, thin-pool data and metadata usage, and snapshot fill, with a days-to-full projection from growth observed between runs. |
| [`win-optional-features-audit/win_optional_features_audit.rb`](win-optional-features-audit/) | Windows | Enumerates Windows optional features over WMI, flags SMBv1, PowerShell 2.0, Telnet and other legacy attack surface by severity, and emits the exact DISM remediation line. |
| [`sshd-config-audit/sshd_config_audit.rb`](sshd-config-audit/) | Linux | Audits an OpenSSH server config the way sshd reads it -- first-value-wins, Include splicing, and Match blocks that hand back what the global section denied. |
| [`repo-trust-audit/repo_trust_audit.rb`](repo-trust-audit/) | Linux (apt + dnf/yum) | Audits every trusted package repository and its signing keys: trusted=yes / gpgcheck=0, the legacy global apt keyring, expired or revoked keys, and pins above the distribution. |
| [`win-auditpol-audit/win_auditpol_audit.rb`](win-auditpol-audit/) | Windows | Compares the effective advanced audit policy from auditpol.exe against a CIS-style baseline, and flags the legacy-policy override and undersized Security log that silently undo it. |
| [`pam-stack-audit/pam_stack_audit.rb`](pam-stack-audit/) | Linux | Resolves every @include in /etc/pam.d and flags policy gaps and ordering bugs -- a sufficient rule short-circuiting pam_faillock, half-wired lockout, nullok, weak password hashing. |
| [`boot-cmdline-audit/boot_cmdline_audit.rb`](boot-cmdline-audit/) | Linux | Diffs the running kernel command line against /etc/default/grub plus its drop-ins, separating "needs a reboot" from "never configured", and grades both against a hardening baseline. |
| [`win-pagefile-audit/win_pagefile_audit.rb`](win-pagefile-audit/) | Windows | Audits pagefile sizing and crash-dump configuration via WMI across a fleet, catching the hosts that would produce no memory dump at all when they bugcheck. |
| [`db-backup-manager/db_backup_manager.rb`](db-backup-manager/) | Linux / macOS | Streams gzip-compressed PostgreSQL/MySQL logical backups via Open3, enforces a retention policy, and restore-tests the dump into a scratch database. |
| [`ftp-dir-sync/ftp_dir_sync.rb`](ftp-dir-sync/) | Linux / macOS / Windows | Zero-gem one-way directory sync to a remote FTP server using stdlib net/ftp: size/SHA-256 diffing, retries, and recursive orphan cleanup. |
| [`scheduled-task-manager/scheduled_task_manager.rb`](scheduled-task-manager/) | Windows | Idempotent Windows Scheduled Task create/update/remove via the Task Scheduler COM API (WIN32OLE); fixture-tested off Windows. |
[`deploy-webhook-orchestrator/deploy_webhook_orchestrator.rb`](deploy-webhook-orchestrator/) | Linux / macOS / Windows | REST deploy-API orchestrator: trigger, poll to completion with retrying/backoff HTTP, and automatic rollback on failure or timeout. |
[`account-provisioner/account_provisioner.rb`](account-provisioner/) | Linux / macOS | Idempotent local account reconciliation from a YAML spec via Etc -- users, groups, shell, lock state, and SSH authorized_keys, dry-run by default. |
[`power-plan-enforcer/power_plan_enforcer.rb`](power-plan-enforcer/) | Windows | Enforces active power plan (WMI), Fast Startup (registry), and hibernation (powercfg.exe) from one YAML policy; fixture-tested off Windows. |
| [`log-shipper/log_shipper.rb`](log-shipper/) | Linux / macOS / Windows | Tails log files and forwards new lines to syslog (RFC 5424/UDP) and/or an HTTP sink in real time, tracking per-file inode/offset so restarts and rotation never re-ship or drop lines. |
| [`git-release-tagger/git_release_tagger.rb`](git-release-tagger/) | Cross-platform (git) | Computes the next semver bump from Conventional Commits since the last tag, generates a grouped changelog, and creates an annotated git tag (with optional GitHub Release publishing). |
| [`win-rdp-session-manager/win_rdp_session_manager.rb`](win-rdp-session-manager/) | Windows | Audits Remote Desktop/Terminal Services sessions via `quser`, flags idle/disconnected sessions past a threshold, and logs off stale ones behind a `--dry-run` guard. |
| [`mount-option-audit/mount_option_audit.rb`](mount-option-audit/) | Linux | Audits live nosuid/nodev/noexec mount options of /tmp, /var/tmp, /dev/shm, /home and /boot from /proc/self/mountinfo |
| [`kernel-taint-check/kernel_taint_check.rb`](kernel-taint-check/) | Linux | Decodes /proc/sys/kernel/tainted into flags, classifies severity and lists tainting modules |
| [`win-lsa-protection-audit/win_lsa_protection_audit.rb`](win-lsa-protection-audit/) | Windows | Audits RunAsPPL, WDigest, LmCompatibilityLevel and anonymous-access registry settings |
| [`cpu-vuln-mitigation-audit/cpu_vuln_audit.rb`](cpu-vuln-mitigation-audit/) | Linux | Reports every CPU flaw the kernel knows about (Spectre, Meltdown, Retbleed, ...), whether it is mitigated, and any boot switch that turned a mitigation off. |
| [`udp-drop-monitor/udp_drop_monitor.rb`](udp-drop-monitor/) | Linux | Measures UDP receive-buffer drops per second from `/proc/net/snmp` and names the socket and process that lost the datagrams. |
| [`win-proxy-audit/win_proxy_audit.rb`](win-proxy-audit/) | Windows | Compares the WinINET, WinHTTP and environment-variable proxy settings and flags stale, conflicting, insecure or unapproved proxies. |

| [`tls-cipher-audit/tls_cipher_audit.rb`](tls-cipher-audit/) | Linux | Pure Ruby OpenSSL fleet auditor for weak TLS protocols and cipher suites -- pins per-version handshakes to build a protocol support matrix, negotiates a worst-case cipher, and reports Nagios-style pass/warn/critical severity. |
| [`usb-device-audit/usb_device_audit.rb`](usb-device-audit/) | Windows | Audits every USB mass-storage device a host has ever seen (live WMI + USBSTOR registry history) against a YAML allow-list, flagging unauthorized devices as CRIT (connected) or WARN (historical); stub-tested off Windows. |
| [`smtp-alert-digest/smtp_alert_digest.rb`](smtp-alert-digest/) | Linux / macOS / Windows | Collects findings from other cron/monitoring scripts into a spool, dedups repeats within a window, and sends one consolidated Net::SMTP digest email instead of one-alert-per-script. |
| [`inotify-limit-audit/inotify_audit.rb`](inotify-limit-audit/) | Linux | Counts inotify watches and instances per user and process against kernel limits. |
| [`win-wmi-persistence-audit/wmi_persistence_audit.rb`](win-wmi-persistence-audit/) | Windows | Audits WMI permanent event subscriptions for code-executing persistence. |
| [`failed-units-report/failed_units.rb`](failed-units-report/) | Linux | Triage report for failed systemd units with failure class, journal tail and advice. |
| proc-state-audit/proc_state_audit.rb | Linux | Finds zombie processes (grouped by the parent that needs fixing) and stuck D-state processes from /proc, with Nagios-style exit codes and a --root fixture mode. |
| win-time-service-audit/win_time_service_audit.rb | Windows | Audits the Windows Time service via w32tm: free-running clock source, stale last-sync, stratum, NtpClient type/enabled, and phase-correction limits. Fixture mode runs off-Windows. |
| core-dump-audit/core_dump_audit.rb | Linux | Audits Linux core-dump handling: core_pattern handler, suid_dumpable, limits.conf core limits and dump-directory disk usage, with the exact fix for each finding. |
| cpu-saturation-monitor/cpu_saturation_monitor.rb | Linux | Splits CPU load into busy, iowait and steal from /proc/stat deltas plus load-per-core and PSI, with a hint per finding and 0/1/2 exit codes. |
| win-uac-audit/win_uac_audit.rb | Windows | Grades User Account Control registry settings (EnableLUA, admin prompt behavior, secure desktop, remote token filtering) with the exact fix; --fixture and --self-test run off-Windows. |
| [`disk-usage-hotspots/disk_usage_report.rb`](disk-usage-hotspots/) | Linux / macOS | Single-pass tree walk reporting biggest directories, biggest files, usage by extension and stale giants (text or JSON). |
| [`cron-job-auditor/cron_job_auditor.rb`](cron-job-auditor/) | Linux / macOS | Pure-Ruby crontab parser: expands schedules, computes next run times and flags every-minute jobs, relative paths and world-writable scripts. |
| [`schtasks-audit/schtasks_audit.rb`](schtasks-audit/) | Windows | Parses `schtasks /query /fo CSV /v` and flags SYSTEM tasks that run from user-writable paths, unquoted paths and failures. |
| route-table-audit/route_table_audit.rb | Linux | Audits /proc/net/route for missing or duplicate default routes, duplicate entries and gateways outside any connected subnet. |
| win-ntlm-audit/win_ntlm_audit.rb | Windows | Audits NTLM hardening registry settings (LmCompatibilityLevel, NoLMHash, session security) with live or snapshot mode. |
| config-lint/config_lint.rb | Linux / macOS / Windows | Lints JSON, YAML and INI config files for syntax errors, duplicate keys, bad permissions and missing required keys. |
| login-defs-audit/login_defs_audit.rb | Linux | Audits /etc/login.defs password-aging policy and checks /etc/shadow accounts that override it, with chage remediation. |
| proc-limits-audit/proc_limits_audit.rb | Linux | Flags processes using a high share of their soft open-files (NOFILE) limit via /proc/PID/limits and fd counts. |
| thp-memory-audit/thp_memory_audit.rb | Linux | Audits Transparent Huge Pages mode, defrag policy and static hugepage usage. |
| win-eventlog-size-audit/win_eventlog_size_audit.rb | Windows | Audits Event Log max size, fullness and overwrite policy via WMI Win32_NTEventlogFile. |
| kernel-hw-error-report/kernel_hw_error_report.rb | Linux | Classifies hardware-related kernel log errors (MCE/EDAC memory, disk I/O, ATA, filesystem, PCIe AER, NVMe) from dmesg or journalctl, with per-class counts, advice and 0/1/2 exit codes. |
| win-service-recovery-audit/win_service_recovery_audit.rb | Windows | Audits Windows service failure/recovery actions via sc.exe qfailure: missing actions, crash-loop delays, first-action reboots and non-resetting counters; fixture mode runs on Linux. |
| env-drift-check/env_drift_check.rb | Linux / macOS / Windows | Diffs .env files against a template: missing, extra, empty, placeholder and duplicate keys, without printing values; exit codes gate deploys. |
| [`systemd-override-audit/systemd_override_audit.rb`](systemd-override-audit/) | Linux | Finds masked units, vendor units shadowed by full copies in /etc, and systemd drop-ins; grades risky directives (ExecStart= reset, User=root, NoNewPrivileges=no, Restart=no, secrets in Environment=) with info/warn/crit exit codes. |
| [`listen-queue-monitor/listen_queue_monitor.rb`](listen-queue-monitor/) | Linux | Samples TcpExt ListenOverflows/ListenDrops and per-socket accept-queue fill from `ss -ltn`; alerts on overflow rate, saturated listeners and backlogs capped by somaxconn. |
| [`win-deviceguard-audit/deviceguard_audit.rb`](win-deviceguard-audit/) | Windows | Reads Win32_DeviceGuard via WIN32OLE to prove VBS, Credential Guard and Memory Integrity (HVCI) are running, not just configured, with firmware/reboot hints; fixture mode runs on Linux. |
| [`postfix-queue-monitor/postfix_queue_monitor.rb`](postfix-queue-monitor/) | Linux | Postfix mail-queue health check from `postqueue -j`: per-queue counts/ages, deferral reasons grouped by cause, top stuck domains, Nagios exit codes. |
| [`redis-health-check/redis_health_check.rb`](redis-health-check/) | Linux / macOS / Windows | Zero-gem Redis health check speaking RESP over a raw TCPSocket: memory vs maxmemory, eviction deltas, fragmentation, persistence, replication and client limits. |
| [`bits-job-audit/bits_job_audit.rb`](bits-job-audit/) | Windows | Hunts abused BITS jobs (MITRE T1197) in `bitsadmin /verbose` output: notification command lines, executables dropped in user-writable paths, uploads to untrusted hosts; fixture-driven `--self-test`. |
| [`log-pii-scrubber/log_pii_scrubber.rb`](log-pii-scrubber/) | Linux / macOS / Windows | Redacts or HMAC-pseudonymizes PII and secrets in logs before sharing: emails, IPv4/IPv6, Luhn-validated cards, JWTs, AWS keys, Bearer tokens, `password=` values; streaming, JSON report. |
| [`arp-neighbor-watch/arp_neighbor_watch.rb`](arp-neighbor-watch/) | Linux | Watches `ip -j neigh` for gateway MAC changes against a persisted baseline (ARP spoofing / failover), one MAC claiming many IPs, FAILED/INCOMPLETE pile-ups and table pressure vs `gc_thresh3`; Nagios exit codes. |
| [`win-winrm-audit/win_winrm_audit.rb`](win-winrm-audit/) | Windows | Audits WinRM / PowerShell Remoting via one WSMan: PowerShell snapshot: listeners, HTTPS cert expiry, Basic auth, AllowUnencrypted, CredSSP, TrustedHosts wildcards; snapshot replay + Minitest stub harness. |
| [`rsync-delete-guard/rsync_delete_guard.rb`](rsync-delete-guard/) | Linux / macOS | Wraps `rsync -a --delete`: flock against overlapping runs, refuses empty/unmounted sources, parses a `--dry-run --itemize-changes` plan and aborts before anything is deleted if deletions exceed a count or % of the destination; JSON summary, exit codes. |
| [`cpu-governor-audit/cpu_governor_audit.rb`](cpu-governor-audit/) | Linux | Reads `/sys/devices/system/cpu` cpufreq + `thermal_throttle`: wrong or mixed governors, `scaling_max_freq` caps below hardware max, turbo/boost disabled, throttle counters rising since the last run (state file); Nagios exit codes, Minitest fixtures. |
| [`win-ephemeral-port-audit/win_ephemeral_port_audit.rb`](win-ephemeral-port-audit/) | Windows | Measures Windows dynamic (ephemeral) TCP port usage from one `Get-NetTCPConnection` + `netsh` PowerShell snapshot: % of range per local IP, TIME_WAIT storms, per-process CLOSE_WAIT and BOUND leaks, shrunk range / TcpTimedWaitDelay drift; `--snapshot` replay + Minitest stub harness. |
| [`conntrack-table-monitor/conntrack_table_monitor.rb`](conntrack-table-monitor/) | Linux | Watches the netfilter connection-tracking table from `/proc` only: % of `nf_conntrack_max`, per-CPU `drop`/`insert_failed` deltas between runs (state file), hash-chain length, TIME_WAIT share, top sources/ports; Nagios exit codes, JSON. |
| [`win-schannel-protocol-audit/win_schannel_protocol_audit.rb`](win-schannel-protocol-audit/) | Windows | Reads SChannel `Protocols\<ver>\{Server,Client}` Enabled/DisabledByDefault, weak cipher keys (RC4, 3DES, NULL) and .NET 4.x `SchUseStrongCrypto`/`SystemDefaultTlsVersions` (64- and 32-bit) via `win32/registry`; flags legacy protocols enabled or left to OS default; `--emit-reg` writes a review-only fix; `--snapshot` replay + Minitest stub harness. |
| [`iis-log-retention/iis_log_retention.rb`](iis-log-retention/) | Windows (runs/tests on Linux too) | IIS W3C log retention for every `W3SVC*` folder: dates logs by their `u_exYYMMDD` file name, skips the active file, gzips logs older than N days (CRC32 + size verified, temp-file-then-rename), deletes archives older than M days; dry run unless `--apply`; JSON report, freed-space summary; Minitest suite. |
| [`boot-time-profiler/boot_time_profiler.rb`](boot-time-profiler/) | Linux | Parses `systemd-analyze time`/`blame` into per-phase totals and a ranked slowest-unit report, enforces a `--budget`, and keeps a JSONL boot history to flag unit regressions (median baseline, +2s AND 1.5x) and new units; `--from-dir` for captured output; JSON, exit codes. |
| [`restart-needed-check/restart_needed_check.rb`](restart-needed-check/) | Linux | After patching, scans `/proc/<pid>/maps` and `exe` for deleted (replaced) shared libraries and binaries, filters memfd/shm noise, maps PIDs to systemd units via cgroup v1/v2, and prints safe restart advice; `--units-only` for `xargs systemctl restart`, JSON. |
| [`hyperv-vm-inventory/hyperv_vm_inventory.rb`](hyperv-vm-inventory/) | Windows | Inventories Hyper-V VMs over WMI (`root\virtualization\v2`) with `win32ole`, joining `Msvm_ComputerSystem`, settings, memory and CPU data on the VM GUID; flags stale checkpoints, long-Off/Saved VMs, static memory and old config versions; table/CSV/JSON; Minitest WIN32OLE stub harness. |
| [`tcp-retrans-monitor/tcp_retrans_monitor.rb`](tcp-retrans-monitor/) | Linux | Samples `/proc/net/snmp` and `/proc/net/netstat` twice and turns the deltas into a retransmit ratio (RetransSegs/OutSegs), RTO timeouts/s, SYN retransmits/s and aborts-on-timeout; min-traffic gate so tiny samples are not judged; WARN/CRIT % thresholds, table or JSON-per-sample, `--proc-root` for captured files; Minitest suite. |
| [`linux-capabilities-audit/linux_caps_audit.rb`](linux-capabilities-audit/) | Linux | Finds Linux capabilities a SUID sweep misses: parses `getcap -r` (old and new libcap formats, `=ep` = all caps), decodes `CapEff`/`CapAmb` from `/proc/<pid>/status` for non-root processes, rates HIGH/MEDIUM, allowlists ping/mtr/newuidmap, and reports NEW/CHANGED/REMOVED against a saved baseline; JSON, exit codes; Minitest suite. |
| [`win-ps-logging-audit/win_ps_logging_audit.rb`](win-ps-logging-audit/) | Windows (logic tests run on any OS) | Reads the registry (64-bit view) to check PowerShell logging posture: Script Block Logging (4104), Module Logging with `*`, Transcription to a UNC path with invocation headers, PowerShell 7's separate PowerShellCore policy, the PowerShell 2.0 downgrade engine, and Operational log size; PASS/WARN/FAIL with GPO/cmdlet fixes, JSON, `--fixture` for any-OS testing; Minitest fake-registry harness. |
| [`irq-affinity-report/irq_affinity_report.rb`](irq-affinity-report/) | Linux | Samples `/proc/interrupts` twice, turns counters into per-CPU device-IRQ rates, joins `smp_affinity_list`/`effective_affinity_list`, and flags an overloaded CPU, a dominant single-CPU IRQ, or several NIC/disk queues stacked on one core; irqbalance check, suggested `smp_affinity_list` moves, `--snapshot` offline mode, JSON, exit codes. |
| [`pid-exhaustion-monitor/pid_exhaustion_monitor.rb`](pid-exhaustion-monitor/) | Linux | Measures task (thread) headroom against `kernel.pid_max`, `kernel.threads-max`, every cgroup `pids.max` (v1 and v2, `pids.events` refused-fork counter escalates to CRIT) and RLIMIT_NPROC; top thread-holding processes and users; WARN/CRIT thresholds, JSON, 0/1/2 exit codes. |
| [`win-smb-signing-audit/win_smb_signing_audit.rb`](win-smb-signing-audit/) | Windows (logic tests run on any OS) | Reads the registry (64-bit view) for SMB server/client `RequireSecuritySignature`, SMB1 server and `mrxsmb10` client driver, insecure guest logons (policy key first) and encryption; grades unset values by OS build (26100+ secure by default), PASS/WARN/FAIL with `Set-Smb*Configuration` fixes, JSON, `--fixture`; stubbed `Win32::Registry` harness. |
| [`deleted-open-files/deleted_open_files.rb`](deleted-open-files/) | Linux | Walks `/proc/*/fd` for descriptors on files that were deleted while still open (the classic df-vs-du gap), deduplicates by (device, inode), totals space per process, prints `: > /proc/PID/fd/FD` reclaim hints; `--min-size`, `--warn` threshold exit code, JSON. |
| [`io-scheduler-audit/io_scheduler_audit.rb`](io-scheduler-audit/) | Linux | Classifies block devices (NVMe/SSD/HDD/virtual, not trusting virtio's `rotational=1`), checks the active I/O scheduler and `read_ahead_kb` against a per-class policy (YAML override), WARN/CRIT findings, writes persistent udev rules with `--udev`, JSON, 0/1/2 exit codes. |
| [`win-laps-audit/win_laps_audit.rb`](win-laps-audit/) | Windows (logic tests run on any OS) | Resolves the effective Windows LAPS policy the way Windows does (first of CSP / GPO / local config / legacy AdmPwd registry roots with any value wins, no merging), fills documented defaults, flags backup disabled, clear-text AD backup, long rotation, short/legacy complexity, shadowed GPOs; `--fixture`, JSON; stubbed `Win32::Registry` harness. |
| [`numa-balance-report/numa_balance_report.rb`](numa-balance-report/) | Linux | Reads per-node `meminfo`/`numastat`/`cpulist`/`distance` from sysfs to report free memory, numa_miss and remote-access rates per NUMA node, flags starving nodes and free-memory imbalance, optional `--pid` page placement from `/proc/PID/numa_maps`; `--root` fixtures, JSON, 0/1/2 exit codes. |
| [`disk-fill-forecast/disk_fill_forecast.rb`](disk-fill-forecast/) | Linux | Samples `df -P -k -T` into a flock-protected JSONL history, fits a least-squares trend per mount and alerts on hours-until-target (default 95%) instead of static % used, downgrades noisy fits by r², flat/shrinking detection, JSON, 0/1/2 exit codes. |
| [`win-boot-perf-report/win_boot_perf_report.rb`](win-boot-perf-report/) | Windows (logic tests run on any OS) | Pulls Diagnostics-Performance Event IDs 100-103 via `Get-WinEvent ... ToXml()`, parses with REXML into a boot-time history (main-path/post-boot, degraded flags, >1.25x median) and ranks the apps/drivers/services that slowed boots by summed DegradationTime; `--xml-file` offline mode, JSON; mocked `IO.popen` harness. |
| [`softnet-drop-monitor/softnet_drop_monitor.rb`](softnet-drop-monitor/) | Linux | Diffs two samples of `/proc/net/softnet_stat` per CPU to catch kernel receive-path packet drops (backlog overflow), softirq `time_squeeze` and RSS/RPS imbalance; interval or cron `--state` mode, sysctl advice, JSON, 0/1/2 exit codes. |
| [`buddyinfo-frag-report/buddyinfo_frag_report.rb`](buddyinfo-frag-report/) | Linux | Reads `/proc/buddyinfo` and grades each memory zone by unusable-free-space index for a chosen allocation order (default 2 MiB), cross-checked with `compact_fail` and `thp_fault_fallback` from `/proc/vmstat`; JSON, 0/1/2 exit codes. |
| [`win-crashdump-audit/win_crashdump_audit.rb`](win-crashdump-audit/) | Windows (logic tests run on any OS) | Audits crash dump readiness from `reg query` of `CrashControl` and `PagingFiles` (dump type vs policy, missing page file, AutoReboot/LogEvent/Overwrite) and inventories `MEMORY.DMP` and minidumps for recent crashes and disk use; JSON, 0/1/2 exit codes. |
| [`bond-failover-monitor/bond_failover_monitor.rb`](bond-failover-monitor/) | Linux | Bond health from `/proc/net/bonding`: down slaves, failovers and new link failures since the last run, speed mismatches, LACP aggregator splits |
| [`disk-io-latency-monitor/disk_io_latency_monitor.rb`](disk-io-latency-monitor/) | Linux | Per-disk read/write latency (await), queue depth, util% and throughput from two samples of `/proc/diskstats`, with thresholds and exit codes |
| [`win-activation-audit/win_activation_audit.rb`](win-activation-audit/) | Windows (logic tests run on any OS) | Windows and Office activation state via WMI: licence status, channel, days remaining, KMS host, and KMS clients that have stopped renewing |

Each subdirectory has its own README with prerequisites, usage, a walkthrough of how the
script works, example output, troubleshooting notes, and ideas for extending it.

## Quick start

```
git clone <this-repo-url>
cd ruby-devops-toolkit

# Linux permission audit
ruby perm-audit/perm_audit.rb /etc /home

# NTP drift check
ruby ntp-drift/ntp_drift.rb pool.ntp.org time.cloudflare.com

# Windows service audit (run on Windows, elevated)
ruby service-audit\service_audit.rb
```

## Design notes

- **No gems by default.** Everything here runs on a stock Ruby install â `find`, `etc`,
`socket`, `win32ole`, `optparse`, `json` from the standard library. Nothing to `bundle install` on a box you're trying to audit quickly.
- **Text and `--json` output** on every script, so each one works equally well read by a
human on a terminal or piped into a monitoring/alerting pipeline.
- **Exit codes matter.** Every script exits non-zero when it finds something CRIT, so they
drop straight into cron, CI, or a Nagios-style check without extra wrapping.

## Testing notes

The permission auditor and NTP drift checker were tested against live/simulated environments
before being published â the Linux script was run against real system directories, and the
NTP client's protocol math was validated against a loopback mock SNTP server with a known,
simulated clock offset. The Windows service auditor's detection logic was verified with a
WIN32OLE stub test harness feeding realistic `Win32_Service` fixtures, since it depends on
WMI, which requires a real Windows host. See each script's README for the specifics.

The user account auditor and API health checker were both tested live in a Linux sandbox
(against real `/etc/passwd`/`/etc/shadow` fixtures and a local WEBrick mock server,
respectively). The scheduled task auditor's WIN32OLE integration could not be run against a
real Windows host in this environment; its risk-scoring logic (`evaluate_task`) is instead
fully unit-tested with realistic WIN32OLE-shaped fixtures â see
`scheduled-task-audit/scheduled_task_audit_test.rb`.

The process monitor and disk usage reporter were both tested live in a Linux sandbox â the
process monitor against real backgrounded processes (including a CPU-bound loop to trigger
CRIT thresholds), and the disk usage reporter against a scratch directory tree with
backdated/oversized files plus a real `df`-based threshold check. The PowerShell bridge's
`Open3`/JSON-parsing/retry/timeout logic is fully unit-tested with a stub shell-runner
feeding realistic `ConvertTo-Json`-shaped fixtures, since `powershell.exe` itself isn't
available in this environment â see `powershell-bridge/powershell_bridge_test.rb`.

The firewall drift auditor and repo governance auditor were both verified against hand-built
fixtures in a Linux sandbox with no root and no network access to `api.github.com` â the
firewall auditor against two hand-built `iptables-save` snapshots (compliant and deliberately
drifted), and the governance auditor against a local WEBrick stub implementing the three
GitHub REST endpoints it depends on. The Docker health auditor's dual transport (Unix-socket
and TCP) was exercised against two local stub servers serving the same four-container
fixture set, since no real Docker daemon was available. See each script's README for the
specifics.

The log rotate manager and SSH key auditor were both tested live in a Linux sandbox against
real files and real `ssh-keygen`-generated fixtures respectively. The Windows firewall
auditor's WMI integration could not be run against a real Windows host in this environment;
its join logic (`RuleBuilder`) and risk engine (`evaluate_rule`) are instead fully
unit-tested with realistic WIN32OLE-shaped fixtures â see
`windows-firewall-audit/win_firewall_audit_test.rb`.

The certificate store auditor and memory pressure monitor were both tested live in a Linux
sandbox against real fixtures â the cert/key auditor against `openssl`-generated certs and
keys covering all six code paths (healthy, expiring, expired, weak key, mismatched pair,
world-readable key), and the memory pressure monitor against the sandbox's real
`/proc/meminfo`/`/proc/pressure/memory` plus hand-built fixture files (via the
`--meminfo-path`/`--psi-path` overrides) to exercise the WARN/CRIT and swap-pressure code
paths deterministically. The NTFS ACL auditor depends on Windows-only `icacls.exe`, which
wasn't available in this environment; its parsing (`parse_icacls_output`) and risk-evaluation
(`evaluate_ace`) logic is instead fully unit-tested with an injectable `runner:` feeding
realistic `icacls` output â see `ntfs-acl-audit/ntfs_acl_audit_test.rb` (11 tests, all
passing).

The sshd config auditor and repository trust auditor were both tested live in a Linux sandbox -- the sshd auditor against a fixture tree with an Include drop-in and two Match blocks (one of which deliberately re-enables root password logins), and the repository auditor against both the sandbox's real apt configuration and a fixture tree containing a trusted=yes repo, a gpgcheck=0 dnf repo, a Pin-Priority 1001 stanza and two genuinely expired/expiring GPG keys generated with gpg --faked-system-time. The Windows audit policy auditor depends on auditpol.exe and Win32::Registry, neither of which exists on Linux; its CSV parser, baseline scoring and registry rules are instead covered by an 18-check stub harness that injects a fake command runner and a fixture registry hash, plus a portable --self-test mode -- see win-auditpol-audit/README.md for what that does and does not prove.

The log shipper and git release tagger were both tested live against real infrastructure in a Linux sandbox -- the log shipper against real files on disk, a real bound UDPSocket standing in for a syslog server, and a real local TCPServer HTTP stub (covering offset tracking, rotation detection, and partial-sink-failure handling), and the release tagger against a real throwaway git repository with real commits, including reading a real `git tag -a` back out of the repo afterward to confirm its message. The RDP session manager depends on Windows-only `quser.exe`/`logoff.exe`; its fixed-width column parser and idle/disconnect threshold logic are instead fully unit-tested against real captured `quser` output (including the blank-SESSIONNAME disconnected-session edge case) fed through a stubbed process runner -- see `win-rdp-session-manager/test_win_rdp_session_manager.rb` (22 assertions, all passing).

## License

MIT â see [LICENSE](LICENSE). Use it, fork it, ship it.

## Contributing

Issues and PRs welcome â especially more test coverage, additional platforms, or edge cases
these scripts don't yet handle.
