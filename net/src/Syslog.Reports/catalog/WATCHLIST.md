# Audit watchlist: default catalog

Generated from `watchlist.json`, which the server reads. It lists the events the weekly audit packet and the alerts look for. Each rule names the NIST SP 800-53 Rev 5 controls it serves and the guidance it comes from. Rules can be switched off, retuned or added in the file; every change to it is recorded in the audit log.

NIST 800-53 sets *which kinds* of events to log and review (AU-2, AU-6, AC-2 and others), not event numbers. The concrete events come from guidance that maps those controls onto each platform: Microsoft's *Appendix L: Events to Monitor*, the NSA's *Spotting the Adversary*, and the DISA STIGs for Windows Server and RHEL 8.

**Flag column:** *always* = every occurrence is listed; *threshold* = listed when the count in the window reaches the limit; *after hours* = outside business hours; *baseline* = unusual compared with that host's last 6 weeks; *silence* = an expected sender stops sending.

**Site settings** (in the same file): business hours 06:00–18:00, Mon, Tue, Wed, Thu, Fri; baseline 6 weeks; lists of privileged accounts, service accounts and critical hosts (empty until filled in).

## Windows (43 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source |
|---|---|---|---|---|---|
| Audit or event log cleared | 1102 (Security); 104 (System, Microsoft-Windows-Eventlog) | high | always | AU-9, AU-6, AU-12 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary |
| Audit policy or object auditing changed | 4719, 4906, 4907, 4912, 4715, 4902 (Security) | high | always | AU-2, AU-12, AU-9, CM-6 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Audit events lost, audit log full, or event logging stopped | 4612, 4621, 1100, 1104 (Security) | high | always | AU-5, AU-4, AU-9 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Monitored security pattern, replay attack, or special-group logon | 4618, 4649, 4964 (Security) | high | always | SI-4, AU-6 | Microsoft Appendix L: Events to Monitor |
| User account created | 4720 (Security) | high | always | AC-2(4), AU-2 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| User account deleted | 4726 (Security) | high | always | AC-2(4), AU-2 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Account locked out | 4740 (Security) | high | always | AC-7, AC-2(4) | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) |
| SID history added to an account (or attempted) | 4765, 4766 (Security) | high | always | AC-2(4), AC-6 | Microsoft Appendix L: Events to Monitor |
| Password hash of an account accessed | 4782 (Security) | high | always | IA-5, AC-6 | Microsoft Appendix L: Events to Monitor |
| Directory Services Restore Mode password set | 4794 (Security) | high | always | AC-6, IA-5 | Microsoft Appendix L: Events to Monitor |
| Member added to a security group (including Administrators) | 4728, 4732, 4756 (Security) | high | always | AC-2(4), AC-6(9) | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) |
| Repeated failed logons for one account | 4625 (Security) | high | threshold: 10 in 15 min per user | AC-7, AU-6, SI-4 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) |
| Repeated failed logons from one source address | 4625 (Security) | high | threshold: 20 in 15 min per source ip | AC-7, SI-4 | NSA Spotting the Adversary |
| User right or system access granted or removed | 4704, 4705, 4717, 4718 (Security) | high | always | AC-6, CM-6 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| New service installed | 4697 (Security); 7045 (System, Service Control Manager) | high | always | CM-7, CM-3, SI-4 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) |
| Code integrity: file or driver image hash not valid | 5038, 6281 (Security) | high | always | SI-7 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary |
| Microsoft Defender detected malware or took action | 1006, 1007, 1015, 1116, 1117 (Microsoft-Windows-Windows Defender/Operational) | high | always | SI-3 | NSA Spotting the Adversary |
| Microsoft Defender protection disabled or its settings changed | 5001, 5004, 5007, 5010, 5012 (Microsoft-Windows-Windows Defender/Operational) | high | always | SI-3, CM-6 | NSA Spotting the Adversary |
| Windows Firewall service or driver failed | 5027, 5028, 5029, 5030, 5035, 5037 (Security) | high | always | SC-7, SI-4 | Microsoft Appendix L: Events to Monitor |
| System time changed | 4616 (Security) | medium | baseline | AU-8 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| User account enabled or disabled | 4722, 4725 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| User account changed or renamed | 4738, 4781 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Password reset by another account | 4724 (Security) | medium | always | AC-2(4), IA-5 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Account unlocked | 4767 (Security) | medium | always | AC-7, AC-2(4) | Microsoft Appendix L: Events to Monitor |
| Member removed from a security group | 4729, 4733, 4757 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Security group created, changed or deleted | 4727, 4731, 4754, 4730, 4734, 4758, 4735, 4737, 4755, 4764 (Security) | medium | always | AC-2(4) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| ACL set on members of administrators groups | 4780 (Security) | medium | always | AC-6 | Microsoft Appendix L: Events to Monitor |
| Interactive or remote logon outside business hours | 4624 (Security) types 2,10,11 | medium | after hours | AC-2(12), AU-6 | DISA Windows Server 2022 STIG (audit policy) |
| Scheduled task created, changed, enabled, disabled or deleted | 4698, 4699, 4700, 4701, 4702 (Security) | medium | always | CM-3, SI-4 | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| AppLocker blocked or would have blocked a program | 8003, 8004, 8006, 8007 (Microsoft-Windows-AppLocker/*) | medium | always | CM-7(5), CM-11 | NSA Spotting the Adversary |
| Windows Firewall rule or setting changed | 4946, 4947, 4948, 4950 (Security); 2004, 2005, 2006, 2033 (Microsoft-Windows-Windows Firewall With Advanced Security/Firewall) | medium | always | SC-7, CM-6 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary |
| Group Policy processing errors (security policy may not apply) | 1125, 1127, 1129 (System, Microsoft-Windows-GroupPolicy); 6145 (Security) | medium | baseline | CM-6 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary |
| Kerberos or domain policy changed | 4713, 4739 (Security) | medium | always | CM-6, IA-5 | Microsoft Appendix L: Events to Monitor |
| Unexpected shutdown or crash (bugcheck) | 6008 (System, EventLog); 41 (System, Microsoft-Windows-Kernel-Power); 1001 (System, Microsoft-Windows-WER-SystemErrorReporting) | medium | always | SI-4, AU-12 | NSA Spotting the Adversary |
| External device connected (removable storage) | 6416, 4663 (Security) | medium | always | MP-7, SC-41 | NSA Spotting the Adversary; DISA Windows Server 2022 STIG (audit policy) |
| User changed own password | 4723 (Security) | low | baseline | IA-5 | Microsoft Appendix L: Events to Monitor |
| Logon with explicit credentials (runas, mapped credentials) | 4648 (Security) | low | baseline | AC-6(9), AU-6 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary |
| Special privileges assigned to a logon (admin-equivalent) | 4672 (Security) | low | baseline | AC-6(9) | Microsoft Appendix L: Events to Monitor; DISA Windows Server 2022 STIG (audit policy) |
| Remote desktop session reconnected or disconnected | 4778, 4779 (Security) | low | baseline | AC-17 | Microsoft Appendix L: Events to Monitor; NSA Spotting the Adversary |
| Software installed or removed (Windows Installer) | 11707, 11724, 1033, 1034 (Application, MsiInstaller) | low | always | CM-11, CM-8 | NSA Spotting the Adversary |
| System started, shut down or restarted | 4608, 4609 (Security); 1074 (System, User32); 6005, 6006 (System, EventLog) | low | always | AU-12 | DISA Windows Server 2022 STIG (audit policy) |
| Service failed or terminated unexpectedly | 7022, 7023, 7024, 7026, 7031, 7032, 7034 (System, Service Control Manager) | low | baseline | SI-4 | NSA Spotting the Adversary |
| Application crash or hang | 1000 (Application, Application Error); 1002 (Application, Application Hang) | low | baseline | SI-4 | NSA Spotting the Adversary |

## RHEL 8 (34 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source |
|---|---|---|---|---|---|
| Repeated failed logins for one account (ssh, console, PAM) | message pattern | high | threshold: 10 in 15 min per user | AC-7, AU-6, SI-4 | DISA RHEL 8 STIG (auditd rules); RHEL 8 security hardening guide |
| Repeated failed logins from one source address | message pattern | high | threshold: 20 in 15 min per source ip | AC-7, SI-4 | DISA RHEL 8 STIG (auditd rules) |
| Account locked by faillock | message pattern | high | always | AC-7, AC-2(4) | DISA RHEL 8 STIG (auditd rules) |
| Direct root login | message pattern | high | always | AC-6(9), IA-2(5) | DISA RHEL 8 STIG (auditd rules) |
| sudo refused or failed | message pattern | high | always | AC-6(9), AC-7 | DISA RHEL 8 STIG (auditd rules) |
| User or group created, changed or deleted | message pattern | high | always | AC-2(4), AU-2 | DISA RHEL 8 STIG (auditd rules) |
| Account database files changed (/etc/passwd, shadow, group...) | message pattern | high | always | AC-2(4), AU-12 | DISA RHEL 8 STIG (auditd rules) |
| sudo configuration changed | message pattern | high | always | AC-6, CM-6 | DISA RHEL 8 STIG (auditd rules) |
| Audit daemon stopped | message pattern | high | always | AU-5, AU-9, AU-12 | DISA RHEL 8 STIG (auditd rules) |
| Audit rules or configuration changed | message pattern | high | always | AU-2, AU-12, AU-9 | DISA RHEL 8 STIG (auditd rules) |
| Audit storage low or full | message pattern | high | always | AU-5, AU-4 | DISA RHEL 8 STIG (auditd rules) |
| Logging service stopped | message pattern | high | always | AU-5, AU-9 | DISA RHEL 8 STIG (auditd rules) |
| SELinux set to permissive or disabled | message pattern | high | always | AC-3, CM-6 | DISA RHEL 8 STIG (auditd rules) |
| Kernel module loaded or removed | message pattern | high | always | CM-7, AU-12, SI-7 | DISA RHEL 8 STIG (auditd rules) |
| AIDE found file changes | message pattern | high | always | SI-7, CM-3 | DISA RHEL 8 STIG (auditd rules) |
| Antivirus detection | message pattern | high | always | SI-3 | DISA RHEL 8 STIG (auditd rules) |
| Antivirus stopped or disabled | message pattern | high | always | SI-3 | DISA RHEL 8 STIG (auditd rules) |
| SSH server configuration changed | message pattern | high | always | AC-17, CM-6 | RHEL 8 security hardening guide |
| SSH login outside business hours | message pattern | medium | after hours | AC-2(12), AC-17 | DISA RHEL 8 STIG (auditd rules) |
| su to root | message pattern | medium | always | AC-6(9) | DISA RHEL 8 STIG (auditd rules) |
| Password or password-aging changed | message pattern | medium | always | AC-2(4), IA-5 | DISA RHEL 8 STIG (auditd rules) |
| SELinux policy or boolean changed | message pattern | medium | always | AC-3, CM-6 | DISA RHEL 8 STIG (auditd rules) |
| System time changed | message pattern | medium | baseline | AU-8 | DISA RHEL 8 STIG (auditd rules) |
| Unsuccessful file access (permission denied) | message pattern | medium | threshold: 25 in 60 min per host + user | AU-12, AC-3 | DISA RHEL 8 STIG (auditd rules) |
| Filesystem mounted or unmounted | message pattern | medium | always | AU-12, MP-7 | DISA RHEL 8 STIG (auditd rules) |
| Software installed, updated or removed | message pattern | medium | always | CM-11, CM-3, CM-8 | DISA RHEL 8 STIG (auditd rules); RHEL 8 security hardening guide |
| Host firewall changed | message pattern | medium | always | SC-7, CM-6 | DISA RHEL 8 STIG (auditd rules) |
| Kernel errors (out of memory, faults, disk I/O) | message pattern | medium | baseline | SI-4 | RHEL 8 security hardening guide |
| sudo command run | message pattern | low | baseline | AC-6(9), AU-2 | DISA RHEL 8 STIG (auditd rules) |
| Audited privileged program run (auditd 'privileged' key) | message pattern | low | baseline | AC-6(9), AU-12 | DISA RHEL 8 STIG (auditd rules) |
| SELinux denials | message pattern | low | baseline | AC-3, SI-4 | RHEL 8 security hardening guide |
| File permission, owner or attribute changes (audited) | message pattern | low | baseline | AU-12, AC-3 | DISA RHEL 8 STIG (auditd rules) |
| Audited file deletions | message pattern | low | baseline | AU-12 | DISA RHEL 8 STIG (auditd rules) |
| System boot, shutdown or reboot | message pattern | low | always | AU-12 | DISA RHEL 8 STIG (auditd rules) |

## Network devices (7 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source |
|---|---|---|---|---|---|
| Failed device logins | message pattern | high | threshold: 5 in 15 min per host + source ip | AC-7, SI-4 | Cisco IOS system message guide |
| Device configuration changed | message pattern | high | always | CM-3, CM-6, AU-12 | Cisco IOS system message guide |
| Port security violation or port disabled | message pattern | high | always | AC-3, SC-7 | Cisco IOS system message guide |
| Device reloaded or restarted | message pattern | medium | always | AU-12, SI-4 | Cisco IOS system message guide |
| Device login | message pattern | low | after hours | AC-2(12), AC-17 | Cisco IOS system message guide |
| Interface down | message pattern | low | baseline | SI-4, SC-7 | Cisco IOS system message guide |
| Traffic denied by access list | message pattern | low | threshold: 100 in 60 min per host + source ip | SC-7, SI-4 | Cisco IOS system message guide |

## All senders (1 rules)

| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source |
|---|---|---|---|---|---|
| Expected sender has gone silent | coverage check | high | silence | AU-5, SI-4 | Site requirement |

## Controls covered

| Control | Rules |
|---|---|
| AC-2(12) | 3 |
| AC-2(4) | 15 |
| AC-3 | 6 |
| AC-6 | 6 |
| AC-6(9) | 8 |
| AC-7 | 9 |
| AC-17 | 4 |
| AU-2 | 6 |
| AU-4 | 2 |
| AU-5 | 5 |
| AU-6 | 6 |
| AU-8 | 2 |
| AU-9 | 6 |
| AU-12 | 16 |
| CM-3 | 5 |
| CM-6 | 12 |
| CM-7 | 2 |
| CM-7(5) | 1 |
| CM-8 | 2 |
| CM-11 | 3 |
| IA-2(5) | 1 |
| IA-5 | 6 |
| MP-7 | 2 |
| SC-7 | 6 |
| SC-41 | 1 |
| SI-3 | 4 |
| SI-4 | 18 |
| SI-7 | 3 |

## What the hosts must send

The watchlist can only flag what reaches the server:

- **Windows:** the audit policy categories required by the Windows Server STIG (account logon, account management, logon/logoff, policy change, privilege use, system, object access for removable storage) must be enabled, and the forwarder must send the Security, System and Application logs, plus Defender, Firewall and AppLocker logs if those rules are to work.
- **RHEL 8:** the auditd rules required by the RHEL 8 STIG must be loaded, and audit records must reach syslog (the `syslog` plugin in `/etc/audit/plugins.d/syslog.conf` set to `active = yes`), or the rules that match `type=` and `key=` will see nothing. sshd, sudo and PAM messages arrive through normal syslog either way.
- **Network devices:** login and configuration-change logging enabled (for Cisco: `login on-failure log`, `login on-success log`, `archive log config`).
