# Audit watchlist

Generated from `watchlist.json` by `SyslogServer.exe watchlist`. It lists the events the weekly audit packet and the daily report look for. Each rule names the NIST SP 800-53 Rev 5 controls it serves and the guidance it comes from. Rules can be switched off, retuned or added in the file; every change to it is recorded in the server's audit log.

NIST 800-53 sets *which kinds* of events to log and review (AU-2, AU-6, AC-2 and others), not event numbers. The concrete events come from guidance that maps those controls onto each platform: Microsoft's *Appendix L: Events to Monitor*, the NSA's *Spotting the Adversary*, and the DISA STIGs for Windows Server and RHEL 8.

**Flag column:** *always* = every occurrence is listed; *threshold* = listed when the count in the window reaches the limit; *after hours* = outside business hours; *baseline* = unusual compared with that host's history; *silence* = an expected sender stops sending.

**Site settings:** business hours 06:00–18:00, Mon, Tue, Wed, Thu, Fri; baseline 6 weeks; privileged accounts: none yet; service accounts: none yet; critical hosts: none yet.

Catalog version 8; 112 of 112 rules active; file SHA-256 `4dea278fd55215d3a75c1ee589e107ddf54c2771cdb0be631403fb8bace1f657`.

## Windows (62 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source | On |
|---|---|---|---|---|---|---|
| Account locked out | 4740 (Security) | high | always | AC-7, AC-2(4) | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) | yes |
| Attempt to set the Directory Services Restore Mode password | 4794 (Security) | high | always | AC-6, IA-5 | Microsoft Appendix L: Events to Monitor | yes |
| Audit events lost, security log full, or event logging error | 4612, 4621, 1101, 1104, 1108 (Security) | high | always | AU-5, AU-4, AU-9 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Audit or event log cleared | 1102 (Security); 104 (System, Microsoft-Windows-Eventlog) | high | always | AU-9, AU-6, AU-12 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary | yes |
| Audit policy changed (system, per-user, on an object, or CrashOnAuditFail) | 4719, 4906, 4912, 4715 (Security) | high | always | AU-2, AU-12, AU-9, CM-6 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Code integrity: the hash of a file or its pages is not valid | 5038, 6281 (Security) | high | always | SI-7 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; NSA Event Forwarding Guidance (Recommended Events) | yes |
| Domain trust created, removed or changed | 4706, 4707, 4716 (Security) | high | always | AC-3, CM-6, AU-6 | NSA Event Forwarding Guidance (Recommended Events); Microsoft Appendix L: Events to Monitor | yes |
| Member added to a security group (including Administrators) | 4728, 4732, 4756 (Security) | high | always | AC-2(4), AC-6(9) | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) | yes |
| Microsoft Defender could not remove or quarantine malware it found | 1008, 1118, 1119 (Microsoft-Windows-Windows Defender/Operational) | high | always | SI-3 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Microsoft Defender detected malware or took action | 1006, 1007, 1015, 1116, 1117 (Microsoft-Windows-Windows Defender/Operational) | high | always | SI-3 | NSA Spotting the Adversary | yes |
| Microsoft Defender protection switched off | 5001, 5010, 5012 (Microsoft-Windows-Windows Defender/Operational) | high | always | SI-3, CM-6 | NSA Spotting the Adversary | yes |
| Monitored security pattern, replay attack, or special-group logon | 4618, 4649, 4964 (Security) | high | always | SI-4, AU-6 | Microsoft Appendix L: Events to Monitor | yes |
| New service installed | 4697 (Security); 7045 (System, Service Control Manager) | high | always | CM-7, CM-3, SI-4 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) | yes |
| Password hash of an account accessed | 4782 (Security) | high | always | IA-5, AC-6 | Microsoft Appendix L: Events to Monitor | yes |
| Repeated failed domain logons for one account (seen at the domain controller) | 4771, 4776, 4768 (Security) | high | threshold: 3 in 60 min per user | AC-7, AU-6, SI-4 | NSA Event Forwarding Guidance (Recommended Events); Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Repeated failed logons for one account | 4625 (Security) | high | threshold: 3 in 60 min per user | AC-7, AU-6, SI-4 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) | yes |
| Repeated failed logons from one source address | 4625 (Security) | high | threshold: 20 in 60 min per source ip | AC-7, SI-4 | NSA Spotting the Adversary | yes |
| SID history added to an account (or attempted) | 4765, 4766 (Security) | high | always | AC-2(4), AC-6 | Microsoft Appendix L: Events to Monitor | yes |
| User account created | 4720 (Security) | high | always | AC-2(4), AU-2 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| User account deleted | 4726 (Security) | high | always | AC-2(4), AU-2 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| User right or system access granted or removed | 4704, 4705, 4717, 4718 (Security) | high | always | AC-6, CM-6 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Windows Firewall service or driver failed | 5027, 5028, 5029, 5030, 5035, 5037 (Security); 2009 (Microsoft-Windows-Windows Firewall With Advanced Security/Firewall) | high | always | SC-7, SI-4 | Microsoft Appendix L: Events to Monitor; NSA Event Forwarding Guidance (Recommended Events) | yes |
| ACL set on members of administrators groups | 4780 (Security) | medium | always | AC-6 | Microsoft Appendix L: Events to Monitor | yes |
| Account unlocked | 4767 (Security) | medium | always | AC-7, AC-2(4) | Microsoft Appendix L: Events to Monitor | yes |
| AppLocker blocked or would have blocked a program | 8003, 8004, 8006, 8007 (Microsoft-Windows-AppLocker/*) | medium | always | CM-7(5), CM-11 | NSA Spotting the Adversary | yes |
| Attempt to reset an account's password (by an administrator or another account) | 4724 (Security) | medium | always | AC-2(4), IA-5 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Auditing settings on an object changed | 4907 (Security) | medium | baseline | AU-2, AU-12, AU-9, CM-6 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Certificate Services: settings, permissions or templates changed; service started or stopped; certificate revoked | 4870, 4873, 4874, 4880, 4881, 4882, 4885, 4890, 4891, 4892, 4896, 4897, 4899, 4900 (Security) | medium | always | SC-17, CM-3, AU-6 | NSA Event Forwarding Guidance (Recommended Events); Microsoft Appendix L: Events to Monitor | yes |
| Code integrity log: a driver or file failed a signature or hash check | 3001, 3002, 3003, 3004, 3010, 3023 (Microsoft-Windows-CodeIntegrity/Operational) | medium | baseline | SI-7 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; NSA Event Forwarding Guidance (Recommended Events) | yes |
| Credential Manager credentials backed up or restored | 5376, 5377 (Security) | medium | always | IA-5, AC-6 | NSA Event Forwarding Guidance (Recommended Events); Microsoft Appendix L: Events to Monitor | yes |
| File on removable storage accessed | 4663 (Security) | medium | baseline | MP-7, SC-41 | NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy); NSA Event Forwarding Guidance (Recommended Events) | yes |
| Group Policy processing errors (security policy may not apply) | 1125, 1126, 1127, 1129 (System, Microsoft-Windows-GroupPolicy); 6145 (Security) | medium | baseline | CM-6 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; NSA Event Forwarding Guidance (Recommended Events) | yes |
| Interactive or remote logon outside business hours | 4624 (Security) logon types 2,10,11 | medium | after hours | AC-2(12), AU-6 | DISA Windows Server 2022 STIG (audit policy) | yes |
| Item restored from Microsoft Defender quarantine, or a restore failed | 1009, 1010 (Microsoft-Windows-Windows Defender/Operational) | medium | always | SI-3 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Kerberos, domain or encrypted-data recovery policy changed | 4713, 4714, 4739 (Security) | medium | always | CM-6, IA-5 | Microsoft Appendix L: Events to Monitor | yes |
| Member removed from a security group | 4729, 4733, 4757 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Microsoft Defender real-time protection or engine error | 3002, 5008 (Microsoft-Windows-Windows Defender/Operational) | medium | always | SI-3, SI-4 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Microsoft Defender scan failed | 1005 (Microsoft-Windows-Windows Defender/Operational) | medium | always | SI-3 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Network Policy Server denied access, quarantined a user or locked an account | 6273, 6276, 6279 (Security) | medium | baseline | AC-17, AC-7, IA-2 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Network share created, changed or deleted | 5142, 5143, 5144 (Security) | medium | always | AC-3, CM-3 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| New external device recognized | 6416 (Security) | medium | always | MP-7, SC-41 | NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy); NSA Event Forwarding Guidance (Recommended Events) | yes |
| Scheduled task created, changed, enabled, disabled or deleted | 4698, 4699, 4700, 4701, 4702 (Security) | medium | always | CM-3, SI-4 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Security group created, changed or deleted | 4727, 4731, 4754, 4730, 4734, 4758, 4735, 4737, 4755, 4764 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| System time changed | 4616 (Security) | medium | baseline | AU-8 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Unexpected shutdown or crash (bugcheck) | 6008 (System, EventLog); 41 (System, Microsoft-Windows-Kernel-Power); 1001 (System, Microsoft-Windows-WER-SystemErrorReporting) | medium | always | SI-4, AU-12 | NSA Spotting the Adversary | yes |
| User account changed or renamed | 4738, 4781 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| User account enabled or disabled | 4722, 4725 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Windows Firewall rule or setting changed | 4946, 4947, 4948, 4950 (Security); 2004, 2005, 2006, 2033 (Microsoft-Windows-Windows Firewall With Advanced Security/Firewall) | medium | always | SC-7, CM-6 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary | yes |
| Application crash or hang | 1000 (Application, Application Error); 1002 (Application, Application Hang) | low | baseline | SI-4 | NSA Spotting the Adversary | yes |
| Attempt to change an account's own password | 4723 (Security) | low | baseline | IA-5 | Microsoft Appendix L: Events to Monitor | yes |
| Device configured or started (Plug and Play) | 400, 410 (Microsoft-Windows-Kernel-PnP/*) | low | baseline | MP-7, SC-41 | NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy); NSA Event Forwarding Guidance (Recommended Events) | yes |
| Logon with explicit credentials (runas, mapped credentials) | 4648 (Security) | low | baseline | AC-6(9), AU-6 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary | yes |
| Microsoft Defender could not update its security intelligence or engine | 2001, 2003 (Microsoft-Windows-Windows Defender/Operational) | low | baseline | SI-3 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Microsoft Defender settings changed | 5004, 5007 (Microsoft-Windows-Windows Defender/Operational) | low | baseline | SI-3, CM-6 | NSA Spotting the Adversary | yes |
| Outbound Remote Desktop connection started | 1024 (Microsoft-Windows-TerminalServices-RDPClient/Operational) | low | baseline | AC-17, SI-4 | NSA Event Forwarding Guidance (Recommended Events) | yes |
| Remote desktop session reconnected or disconnected | 4778, 4779 (Security) | low | baseline | AC-17 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary | yes |
| Service failed or terminated unexpectedly | 7000, 7022, 7023, 7024, 7026, 7031, 7032, 7034 (System, Service Control Manager) | low | baseline | SI-4 | NSA Spotting the Adversary | yes |
| Software installed, updated or removed (Windows Installer) | 1022, 1033, 1034, 11707, 11724 (Application, MsiInstaller) | low | always | CM-11, CM-8 | NSA Spotting the Adversary | yes |
| Special privileges assigned to a logon (admin-equivalent) | 4672 (Security) | low | baseline | AC-6(9) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) | yes |
| Successful logon | 4624 (Security) logon types 2,3,7,10,11 | low | context | AC-7, SI-4 | Microsoft Appendix L: 4624 | yes |
| System started, shut down or restarted (including the event log service starting and stopping) | 4608, 4609, 1100 (Security); 1074 (System, User32); 6005, 6006 (System, EventLog) | low | always | AU-12 | DISA Windows Server 2022 STIG (audit policy) | yes |
| Windows Update or servicing failed | 20, 24, 25, 31, 34, 35 (Microsoft-Windows-WindowsUpdateClient/Operational); 1009 (Setup, Microsoft-Windows-Servicing) | low | baseline | SI-2 | NSA Event Forwarding Guidance (Recommended Events) | yes |

## RHEL 8 (40 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source | On |
|---|---|---|---|---|---|---|
| AIDE found file changes | message pattern | high | always | SI-7, CM-3 | DISA RHEL 8 STIG (auditd rules) | yes |
| Account database files changed (/etc/passwd, shadow, group...) | message pattern | high | always | AC-2(4), AU-12 | DISA RHEL 8 STIG (auditd rules) | yes |
| Account locked by faillock | message pattern | high | always | AC-7, AC-2(4) | DISA RHEL 8 STIG (auditd rules) | yes |
| Antivirus detection | message pattern | high | always | SI-3 | DISA RHEL 8 STIG (auditd rules) | yes |
| Antivirus stopped or disabled | message pattern | high | always | SI-3 | DISA RHEL 8 STIG (auditd rules) | yes |
| Audit daemon stopped | message pattern | high | always | AU-5, AU-9, AU-12 | DISA RHEL 8 STIG (auditd rules) | yes |
| Audit rules or configuration changed | message pattern | high | always | AU-2, AU-12, AU-9 | DISA RHEL 8 STIG (auditd rules) | yes |
| Audit storage low or full | message pattern | high | always | AU-5, AU-4 | DISA RHEL 8 STIG (auditd rules) | yes |
| Direct root login | message pattern | high | always | AC-6(9), IA-2(5) | DISA RHEL 8 STIG (auditd rules) | yes |
| Kernel module loaded or removed | message pattern | high | always | CM-7, AU-12, SI-7 | DISA RHEL 8 STIG (auditd rules) | yes |
| Log messages dropped, or forwarding to this server suspended | message pattern | high | always | AU-5, AU-9 | DISA RHEL 8 STIG (auditd rules); RHEL 8 security hardening guide | yes |
| Logging service stopped | message pattern | high | always | AU-5, AU-9 | DISA RHEL 8 STIG (auditd rules) | yes |
| Repeated failed logins for one account (ssh, console, PAM) | message pattern | high | threshold: 3 in 60 min per user | AC-7, AU-6, SI-4 | DISA RHEL 8 STIG (auditd rules); RHEL 8 security hardening guide | yes |
| Repeated failed logins from one source address | message pattern | high | threshold: 20 in 60 min per source ip | AC-7, SI-4 | DISA RHEL 8 STIG (auditd rules) | yes |
| SELinux set to permissive or disabled | message pattern | high | always | AC-3, CM-6 | DISA RHEL 8 STIG (auditd rules) | yes |
| SSH server configuration changed | message pattern | high | always | AC-17, CM-6 | RHEL 8 security hardening guide | yes |
| User or group created, changed or deleted | message pattern | high | always | AC-2(4), AU-2 | DISA RHEL 8 STIG (auditd rules) | yes |
| sudo configuration changed | message pattern | high | always | AC-6, CM-6 | DISA RHEL 8 STIG (auditd rules) | yes |
| sudo refused or failed | message pattern | high | always | AC-6(9), AC-7 | DISA RHEL 8 STIG (auditd rules) | yes |
| Filesystem mounted or unmounted | message pattern | medium | always | AU-12, MP-7 | DISA RHEL 8 STIG (auditd rules) | yes |
| Host firewall changed | message pattern | medium | always | SC-7, CM-6 | DISA RHEL 8 STIG (auditd rules) | yes |
| Kernel errors (out of memory, faults, disk I/O) | message pattern | medium | baseline | SI-4 | RHEL 8 security hardening guide | yes |
| Password or password-aging changed | message pattern | medium | always | AC-2(4), IA-5 | DISA RHEL 8 STIG (auditd rules) | yes |
| Program blocked by application allow-listing (fapolicyd) | message pattern | medium | baseline | CM-7(5), CM-11 | DISA RHEL 8 STIG (fapolicyd) | yes |
| SELinux policy or boolean changed | message pattern | medium | always | AC-3, CM-6 | DISA RHEL 8 STIG (auditd rules) | yes |
| SSH login outside business hours | message pattern | medium | after hours | AC-2(12), AC-17 | DISA RHEL 8 STIG (auditd rules) | yes |
| Scheduled job (cron) created, replaced or deleted | message pattern | medium | always | CM-3, SI-4 | RHEL 8 security hardening guide | yes |
| Software installed, updated or removed | message pattern | medium | always | CM-11, CM-3, CM-8 | DISA RHEL 8 STIG (auditd rules); RHEL 8 security hardening guide | yes |
| System time changed | message pattern | medium | baseline | AU-8 | DISA RHEL 8 STIG (auditd rules) | yes |
| USB storage or other removable device connected | message pattern | medium | always | MP-7, SC-41 | DISA RHEL 8 STIG (USBGuard, usb-storage) | yes |
| Unsuccessful file access (permission denied) | message pattern | medium | threshold: 25 in 60 min per host + user | AU-12, AC-3 | DISA RHEL 8 STIG (auditd rules) | yes |
| su to root | message pattern | medium | always | AC-6(9) | DISA RHEL 8 STIG (auditd rules) | yes |
| Audited file deletions | message pattern | low | baseline | AU-12 | DISA RHEL 8 STIG (auditd rules) | yes |
| Audited privileged program run (auditd 'privileged' key) | message pattern | low | baseline | AC-6(9), AU-12 | DISA RHEL 8 STIG (auditd rules) | yes |
| File permission, owner or attribute changes (audited) | message pattern | low | baseline | AU-12, AC-3 | DISA RHEL 8 STIG (auditd rules) | yes |
| SELinux denials | message pattern | low | baseline | AC-3, SI-4 | RHEL 8 security hardening guide | yes |
| Service failed | message pattern | low | baseline | SI-4 | RHEL 8 security hardening guide | yes |
| Successful login | message pattern | low | context | AC-7, SI-4 | DISA RHEL 8 STIG (login auditing) | yes |
| System boot, shutdown or reboot | message pattern | low | always | AU-12 | DISA RHEL 8 STIG (auditd rules) | yes |
| sudo command run | message pattern | low | baseline | AC-6(9), AU-2 | DISA RHEL 8 STIG (auditd rules) | yes |

## Network devices (9 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source | On |
|---|---|---|---|---|---|---|
| Device blocked logins after repeated failures (quiet mode) | message pattern | high | always | AC-7 | Cisco IOS system message guide | yes |
| Device configuration changed | message pattern | high | always | CM-3, CM-6, AU-12 | Cisco IOS system message guide | yes |
| Failed device logins (including failed enable) | message pattern | high | threshold: 3 in 60 min per host + source ip | AC-7, SI-4 | Cisco IOS system message guide | yes |
| Port security violation or port disabled | message pattern | high | always | AC-3, SC-7 | Cisco IOS system message guide | yes |
| Device reloaded or restarted | message pattern | medium | always | AU-12, SI-4 | Cisco IOS system message guide | yes |
| SNMP requests with a wrong community string or user | message pattern | medium | threshold: 3 in 60 min per host | SI-4, IA-3 | Cisco IOS system message guide | yes |
| Device login | message pattern | low | after hours | AC-2(12), AC-17 | Cisco IOS system message guide | yes |
| Interface down | message pattern | low | baseline | SI-4, SC-7 | Cisco IOS system message guide | yes |
| Traffic denied by access list | message pattern | low | threshold: 100 in 60 min per host + source ip | SC-7, SI-4 | Cisco IOS system message guide | yes |

## All senders (1 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source | On |
|---|---|---|---|---|---|---|
| Expected sender has gone silent | message pattern | high | silence | AU-5, SI-4 | Site requirement | yes |

## Controls covered

| Control | Active rules |
|---|---|
| AC-2(12) | 3 |
| AC-2(4) | 15 |
| AC-3 | 8 |
| AC-6 | 7 |
| AC-6(9) | 8 |
| AC-7 | 14 |
| AC-17 | 6 |
| AU-2 | 7 |
| AU-4 | 2 |
| AU-5 | 6 |
| AU-6 | 9 |
| AU-8 | 2 |
| AU-9 | 8 |
| AU-12 | 17 |
| CM-3 | 8 |
| CM-6 | 15 |
| CM-7 | 2 |
| CM-7(5) | 2 |
| CM-8 | 2 |
| CM-11 | 4 |
| IA-2 | 1 |
| IA-2(5) | 1 |
| IA-3 | 1 |
| IA-5 | 7 |
| MP-7 | 5 |
| SC-7 | 6 |
| SC-17 | 1 |
| SC-41 | 4 |
| SI-2 | 1 |
| SI-3 | 10 |
| SI-4 | 26 |
| SI-7 | 4 |

## What the hosts must send

- **Windows:** the audit policy required by the Windows Server STIG, and the forwarder sending the Security, System and Application logs (plus Defender, Firewall and AppLocker logs for those rules).
- **RHEL 8:** the auditd rules required by the RHEL 8 STIG, with audit records reaching syslog (`active = yes` in `/etc/audit/plugins.d/syslog.conf`); otherwise rules that match `type=` or `key=` see nothing. sshd, sudo and PAM messages arrive through normal syslog either way.
- **Network devices:** login and configuration-change logging enabled (Cisco: `login on-failure log`, `login on-success log`, `archive log config`).

## Correlations

Patterns across rules, each reported as its own item.

| Id | Severity | Pattern | Window | NIST |
| --- | --- | --- | --- | --- |
| corr-failures-then-success-account | high | **Failed logons followed by a successful logon (same account)**: 3+ of win-logon-failures-burst, win-dc-auth-failures, rhel-ssh-failures, net-login-failed, then win-logon-success, rhel-login-success, net-login-success, same user | 60 min | AC-7, AU-6, SI-4 |
| corr-failures-then-success-source | high | **Failed logons followed by a successful logon (same source address)**: 5+ of win-logon-failures-burst, rhel-ssh-failures, net-login-failed, then win-logon-success, rhel-login-success, net-login-success, same source_ip | 60 min | AC-7, SI-4 |
| corr-password-spray | high | **Password spraying: one address failing against many accounts**: win-logon-failures-burst, win-dc-auth-failures, rhel-ssh-failures, net-login-failed from one source_ip for 5+ different user | 60 min | AC-7, SI-4 |
| corr-new-account-privileged | high | **New account followed by a privileged group or sudoers change**: 1+ of win-account-created, rhel-account-mgmt, then win-priv-group-member-added, rhel-sudoers-changed, same host | 60 min | AC-2, AC-6, AU-6 |
| corr-defense-off-then-activity | high | **Logging or protection turned off, followed by other high-risk activity**: 1+ of win-audit-log-cleared, win-audit-policy-changed, win-defender-disabled, rhel-auditd-stopped, rhel-audit-config, rhel-rsyslog-stopped, rhel-av-disabled, rhel-selinux-disabled, then *high, same host | 120 min | AU-5, AU-9, SI-4 |
