# Witness: installing beside the production server

Release 0.18.6. The new server runs on the SAME machine as the current
(production) syslog server until cutover, on its own ports, so the two never
compete: the current server keeps UDP 514; the new one uses UDP 5514 and
TCP 5468. Everything is one program, `SyslogServer.exe`, plus PostgreSQL.

## Upgrading (the production server today): one command

0.18.6 includes the dashboard performance improvements and the 0.18.5 backup and restore reliability changes below, plus everything since 0.3.1: the web console (an overview page, alerts
with desktop notifications, reports with sign-off, search, senders, the
watchlist with a rule tester, live messages, rules, users, settings, system log,
over https), real-time alerts (e-mail within seconds, and
Witness Notifier on the desktop), daily reports and the weekly audit packet (with a
copy-ready logbook entry and one logbook line per incident), failed-login bursts,
lockouts and correlations, review sign-off, backups with a weekly restore test,
health alerts, host names, and per-host daily log files. Collection is unchanged.

1. Right-click `witness_0.18.6.zip`, Extract All, and type `C:\` as the
   destination. That gives `C:\witness_0.18.6\SyslogServer.exe`.
2. PowerShell **as administrator**:

       cd C:\witness_0.18.6
       .\SyslogServer.exe upgrade

   (Afterwards `C:\witness_0.18.6` can be deleted; the program runs from `C:\SyslogV2`.)

Use only a release that has passed build, lab restore and upgrade validation. Check the
downloaded ZIP hash before transfer and again on the destination, against the approved
build record. Do not place extra files inside the extracted release folder. Ensure all
manual maintenance commands have finished before upgrading; the upgrader will refuse
if backup/restore activity or a previous restore PID file is detected. Never delete a
PID file or stop a PostgreSQL process merely to bypass this check.

It does every step and prints one line per step:
- validates the extracted release against SHA256SUMS.txt before stopping the service;
- checks for active backup/restore work and holds the maintenance lock where applicable;
- finds the installed Witness (from the service), checks the new settings;
- stops the service for about a minute (TCP senders hold their messages; UDP
  messages in that minute reach only the old server, which keeps running);
- copies the program in, keeping the previous `SyslogServer.exe` as
  `SyslogServer.exe.previous`, and keeping your `watchlist.json` if you edited it;
- adds the new sections to your `appsettings.json` (keeping every value you
  set; the old file is kept beside it), and **imports from the old server's
  `config.ini`** the e-mail settings (server, port, sender, the same recipients,
  sign-in if any) and the host names (`[hostname]` lines);
- asks for the PostgreSQL `postgres` password once and applies the database
  updates it needs (002, 004, 005, 010, 011);
- starts the service, checks it is collecting, and sends a test e-mail.

At the end it lists every settings change it made. If a step fails it stops
there and says why; nothing after that step is done.

Within a few minutes of starting, Witness makes the daily reports it has data
for (up to 14 days back) and last week's packet, and e-mails them.

## Improved in 0.18.6: dashboard responsiveness and diagnostics

- The GraphQL execution budget defaults to 300 seconds rather than 30 seconds.
  Set `Api:ExecutionTimeoutSeconds` (30–600 seconds) to override it, then restart
  Witness. Individual database commands still have their own timeouts.
- The Overview counts messages for the last five minutes and hour in a single
  scan. Sender cache timestamps respect the hour boundary and completed history refresh.
- Slow or unsuccessful dashboard query stages are logged to the existing
  `service-*.log` files under `Log:Directory`. Look for `Dashboard stage`.
  Log entries contain stage names, elapsed milliseconds and outcome, not message contents.
- Overview and the wall display request sender history separately. Health, backup,
  alert and recent message panels can load while the seven-day scan is running.
  Each section refreshes independently while the screen is open. A failed refresh
  marks the previous snapshot as stale. The original GraphQL overview field remains
  available to older clients. No new database migration is required.

## Fixed in 0.18.5: backup and restore-test reliability

The revised 0.18.5 build checks the configured restore port, PID files and active
backup commands rather than refusing all pg_ctl processes. PostgreSQL's own
Windows service normally uses pg_ctl runservice and must stay running.

- Isolated temporary PostgreSQL configuration, explicit data path/port and verification
  before querying the restored database; backup checksums verified before extraction.
- Bounded launcher waits, restore job deadline, progress stages, terminal run status and
  abandoned-run reconciliation; scheduled and manual operations share a backup lock.
- Improved stale and unavailable backup health reporting; failed restore directories
  retained for diagnosis. No new database schema migration.
- Upgrade verifies its separate release directory and refuses to proceed with active
  maintenance. If it refuses after stopping the service, no program files have been
  copied; follow your approved procedure to return the original service to operation.

## Fixed in 0.18.4: Defender update failures read as scan failures

The rule "Defender failed" grouped ten Defender events into one title, so event
2001 (the security intelligence update failed) was reported as a failed scan.
It is now five rules, each saying what its events mean:

| Rule | Events | Severity |
| --- | --- | --- |
| Defender could not act on malware it found | 1008, 1118, 1119 | high, alert |
| Defender scan stopped with an error | 1005 | medium, alert |
| Defender protection error | 3002, 5008 | medium, alert |
| Item restored from quarantine, or a restore failed | 1009, 1010 | medium, alert |
| Defender could not update its security intelligence or engine | 2001, 2003 | low, listed when unusual |

Update failures no longer raise live alerts. On this network the attempts to
reach Microsoft's online sources fail every time, so they appear in the weekly
packet only when a host has more of them than usual. Check the update source
named in the message: if the offline source itself (a file share or WSUS)
fails, the host's definitions are going stale.

Alerts already raised keep their old title. If you had turned the old
"Defender failed" rule off in the console, set the new rules as you want them;
that choice does not carry over.

## The message panel in 0.18.2

Clicking a message (Live, Search, alerts) shows its text **laid out**: for a
Windows event, the log, event ID, source, type, computer and category, then the
description with its headings and one field per line, as in Event Viewer; for
a Linux audit record, one field per line; for a Cisco message, the facility,
level and mnemonic apart from the text. "Original text" shows the message
exactly as stored, and the choice is remembered. The layout only changes
where lines break: nothing in the message is left out of it (0.18.3 added the
forwarder's criticality and SID-type fields, any text in an audit record that
is not a name=value pair, and what comes before a Cisco tag), and nothing in
storage is changed. The explanation at the top
of the panel reads the fields the same way, so values no longer run into the
next field.

## Fixed in 0.18.1: severity that contradicts the message

The severity shown on a message is the one its sender put on it. Some senders
use a level that contradicts the message itself:

- Cisco files every link change as `%LINK-3-UPDOWN`, level 3 (Error), even when
  the interface came **up**.
- The site's NXLog configuration raises every event 4776 (account validation)
  to Error, including successful ones (error code 0x0).

Live, Search and the message details now show Notice for an interface coming
up and Informational for a successful 4776 or 4768, marked with `*`; the
tooltip gives the level it was sent at and why it differs. The stored message,
the per-host files and Search's severity filter keep the level as sent.

`nxlog\nxlog-witness.conf` now raises those events to Error only when they
failed. On machines where `add-witness-to-nxlog.ps1` was already run, run it
again from the 0.18.1 folder to pick this up (it replaces its own file and
restarts NXLog). The main `nxlog.conf` feeding the old server is unchanged.

## The console in 0.18.0

- The top bar is shorter: Overview, Live, Search, Alerts, Reports, Senders,
  Audit rules, and an **Admin** menu (More for other roles) holding Settings,
  System log and Users. The Watchlist page is now called **Audit rules**; its
  address (`#/watchlist`) and bookmarks still work.
- **Routing** (the old "Rules" page) appears in the Admin menu only while
  routing is switched on (`Routing:Enabled`), and says so when it is off.
  Routing rules are separate from the audit rules: they forward messages or
  write extra files, and are off on purpose until cutover.
- The raw list of every setting is folded under "Advanced" on Settings; the
  Event coverage introduction and its list of senders without audit records
  are folded too; the Audit rules header no longer shows the server file path.

## What changed in the watchlist (0.17.0): Windows events reported as what they mean

Every Windows rule was checked event by event against what Microsoft documents
the event to mean. Where a rule's title or severity said more than the event
does, the event was moved or the rule split:

- **Defender**: only 5001, 5010 and 5012 are "protection switched off" (high).
  5004 and 5007, a Defender setting changing, which Defender does itself during
  updates, are now "settings changed" (low, listed when unusual for the host).
- **User rights** (4704, 4705, 4717, 4718): changes for Hyper-V's built-in
  Virtual Machines group, which Windows makes itself, are no longer listed.
- **Audit policy**: 4902 (the per-user audit table being created, at every
  start-up) is no longer a "policy change". 4907 (an object's audit list
  changed, routine during installs) is its own rule, medium, when unusual.
- **Audit loss**: 1100 (the event log service stopping, at every shutdown) is
  now listed with shutdowns, not as lost audit events. 1101 and 1108 are added.
- **Devices**: 6416 is "new external device recognized". 4663 is listed only
  for removable storage ("file on removable storage accessed"), not for every
  object access. Kernel-PnP 400 and 410 are "device configured or started"
  (low): they are logged for every device, not only USB storage.
- **Code integrity**: the Security-log events (5038, 6281) stay high; the
  operational-log events are their own rule, medium, when unusual.
- The pattern "logging or protection turned off, followed by other high-risk
  activity" follows from these: it now needs a real switch-off to start.

## Fixed in 0.16.2

- **Alerts, "Show the messages in Search"** now opens Search on exactly the
  messages the alert cites (the same ones as its timeline). Before, it searched
  for the account name on the host's display name, which often matched nothing
  or the wrong messages. "show everything in this period" drops the limit.

## Settings an administrator can change in the console (0.16.0)

- **Admin menu, Settings, "Reports and e-mail"**: the weekly audit day, the times the
  weekly packet and the daily report are made, whether each is e-mailed, and
  the recipients. They take effect at once, with no restart. Changing the audit
  day makes one bridging packet so no day is missed.
- **Audit rules page** (called Watchlist before 0.18.0): "Change hours and account lists" for business hours and
  the privileged, service, critical-host and ignored lists. Open a rule to
  switch it off or on, or to change the count and window of a counting rule;
  the same for a correlation. "Put back" returns a rule to what
  `watchlist.json` says. Changes apply within a minute.
- Only administrators see these controls, and every change is written to the
  system log (category "config") with the values before and after. After
  upgrading, sign out and in once so the session carries the new permission.
- The choices are kept in `D:\SyslogV2\site-settings.json` and
  `D:\SyslogV2\watchlist-site.json` and laid over `appsettings.json` and
  `watchlist.json`, which the console never writes. So an upgrade can replace
  `watchlist.json` and the site's choices carry over. A choice made in the
  console wins over the same setting in the file.
- Still changed on the server: ports, the database connection, the console
  certificate, the mail server, backups and how long messages are kept.

## What changed in the watchlist (0.16.1)

A review of every RHEL rule for patterns that matched more than they should:

- **One wrong password was counted two to four times.** RHEL logs several lines
  for one failed attempt (sshd's line, PAM's line, "Invalid user", the audit
  record), and the failed-login rules counted each. A single mistyped password
  could reach "3 failures". Now one line per attempt counts: sshd's own line for
  SSH, PAM's line for the console, su, sudo and desktop logins.
- **"Direct root login" listed every cron job and service** that opens a session
  for root. It now lists only a login as root over SSH or at the console.
- **Antivirus rules matched network messages**, because "ens" (as in the
  interface name ens192) was read as the antivirus product name.
- **Messages at boot were reported as changes**: the audit rules and SELinux
  policy being loaded, and sshd mentioning its own configuration file. Only a
  change by a logged-in user is listed now.
- **Switching SELinux back to enforcing** was reported as switching it off.
- The AIDE, software and kernel-module rules no longer match those words inside
  other words or in unrelated messages.

In 0.16.0:

- **"Account locked by faillock" fired without a lockout.** The rule matched any
  message that mentioned faillock, and every successful login on RHEL 8 lists
  `pam_faillock` among the PAM modules that approved it. It now fires only on
  the `pam_faillock` line that says the account is temporarily locked, or on
  the audit record of the lockout (`RESP_ACCT_LOCK`).

Earlier, in 0.15.0:

- **RHEL audit rules no longer fire when the audit rules are loaded.** At every
  boot auditd logs one record per rule, naming the rule's key. Those were being
  read as the events the rules watch for ("account database files changed",
  "kernel module loaded"...). The key rules now read only real events.
- **Five new RHEL rules**, the counterparts of Windows rules that had none: USB
  storage or another removable device connected (USBGuard, kernel); a program
  blocked by fapolicyd; a scheduled job (cron) created, replaced or deleted; a
  service that failed; and log messages dropped or forwarding to this server
  suspended, as reported by the host itself.
- **Two new network-device rules**: logins blocked after repeated failures
  (quiet mode, the counterpart of a lockout), and SNMP requests with a wrong
  community string. A failed `enable` now counts as a failed device login.
- **The removable-storage rule for Windows** reads the device log under its real
  name (`Microsoft-Windows-Kernel-PnP/Configuration`).

Earlier, in 0.14.0:

- **Failed logins are counted over 60 minutes** (3 for one account, 20 from one
  address), to match an account-lockout window of 60 minutes in Group Policy.
  It was 30. The "failures then a success" and password-spraying patterns use
  60 minutes too.
- **Failed domain logons seen at the domain controller now count**: Kerberos
  pre-authentication failures (4771), failed NTLM validation (4776) and refused
  Kerberos tickets (4768). Before, only 4625 counted, which a domain controller
  does not record for a wrong password typed at another computer. They are
  counted separately from 4625, so one wrong password is never counted twice.
- **More recommended Windows events are watched**: domain
  trusts, network shares created or deleted, Credential Manager backups,
  Certificate Services changes, Network Policy Server denials, outbound Remote
  Desktop, Defender failures, code-integrity and removable-storage events from
  their own logs, and Windows Update failures. `WATCHLIST.md` lists every rule.

The upgrade replaces `watchlist.json` only if it was never edited on site. If
it was, yours is kept and the new one is saved beside it as
`watchlist.json.new`: copy across what you want.

## Real-time alerts and Witness Notifier

Every new message is checked against the watchlist within about 10 seconds.
Each incident raises one alert: an always-rule (a lockout, a cleared audit log,
an account added to Administrators...) at once; a failed-login run when the third
failure within 60 minutes arrives; a correlation when its pattern completes
(failures then a success, password spraying, a new account made privileged,
logging turned off then other activity). Repeats of the same incident update
that alert instead of raising another, so a long run is one e-mail.

- **E-mail**: high-severity alerts by default (`Alerts:EmailMinimum`: high,
  medium, low or none), at most 30 an hour; beyond that they are gathered into
  one digest every 15 minutes.
- **Witness Notifier**: a tray icon (a round W: green, orange, red) for whoever
  is signed in to the server, with a Windows notification for each new alert
  (medium and high by default, `Alerts:NotifyMinimum`). Double-click for the
  list; right-click for the latest reports and "pause for 1 hour". Once, as
  administrator:

      cd C:\SyslogV2
      .\SyslogServer.exe notifier install
      .\SyslogServer.exe alerts test

  The test alert should pop up within a few seconds, and arrive by e-mail.
- **Recorded**: every alert is stored. `.\SyslogServer.exe alerts` lists them;
  `alerts open` the unacknowledged ones; after dealing with one:
  `.\SyslogServer.exe alerts ack 12 --by "Name"` (or `ack all`). Each
  acknowledgement goes to the audit log.

## The web console (once)

The console runs inside the Witness service, over https only. As administrator:

    cd C:\SyslogV2
    .\SyslogServer.exe console setup

It makes a certificate for this server (or keeps the one set in
`Api:CertificateThumbprint`), listens on https port 8443 and opens it in the
firewall, asks for a name and password for the first console administrator,
turns the console on and restarts Witness. Then open `https://<server>:8443`.

Browsers warn about the certificate until each PC trusts it: copy `console.cer`
from `D:\SyslogV2` to the PC, double-click it, Install Certificate, Local
Machine, "Trusted Root Certification Authorities" (or give the console a
certificate from your own CA in `Api:CertificateThumbprint`).

In the console:
- **Overview** (opens first): health, messages in the last 5 minutes and hour,
  senders and how many are overdue, open alerts, the last backup and restore
  test, the last reports and how many weekly packets wait for sign-off, the
  cutover count (matching days in a row, out of 30), a chart of messages per
  hour for the last 48 hours, and the overdue senders. It refreshes every minute.
- **Alerts**: open and past alerts, with what happened, an example message and
  the NIST controls. Operators and admins acknowledge one or several, with a
  note; the acknowledgement is in the audit log. "Turn on desktop notifications"
  makes the browser show new alerts while the console is open in a tab (the
  console checks every 20 seconds). The Alerts tab shows the open count. An
  alert's "Show the messages in Search" opens Search on that host, account and
  time; the list filters by severity and by words.
- **Reports**: the weekly packets and daily reports. The report opens on the
  page; "Downloads" lists the page, the CSV files and the checksum. Operators and admins sign off a weekly packet
  here, with a note: the same record as `review sign`, under their console name.
- **Search**: words, hostname, sender address, event ID, severity, and a time
  range. Words match whole words and the beginnings of words, so "4625" finds
  event 4625 but not record number 94625. The searched text is marked in the
  results, and the total number of matches is shown (when it can be counted
  within a few seconds). "Load older" pages back; "Export CSV"
  saves what is loaded; a message's "Show what this sender sent around it"
  lists the 20 messages before and after from the same address.
- **Senders**: every address that sent in the last 7 to 30 days, with its name,
  the hostnames in its messages, when it last sent, and a bar per day. Each
  sender is judged by its own habit: it is **overdue** when it has been silent
  for more than three times its longest usual gap (and at least 2 hours), so a
  switch that logs twice a day is not flagged after a quiet hour; it is
  **stopped** after 7 days of nothing. Overdue senders come first. A sender's
  page shows the last 48 hours by hour, its severities, programs and event IDs,
  and "Search this sender's messages". Operators and admins can give a sender a
  **name** there: it is used from then on in the console, reports, alerts and
  the per-host log folder, is kept in `D:\SyslogV2\host-aliases.json` (laid
  over `Hosts:Aliases` from appsettings.json), and is recorded in the system log.
- **Audit rules, "Event coverage"**: the events worth collecting from Windows
  hosts, RHEL hosts and network devices, set against this server: for each,
  whether a watchlist rule looks at it and how often it arrived in the last 1,
  7 or 30 days. Pick the kind of sender at the top. "On the watchlist, not
  arriving" points at hosts that do not record or forward an event; "Arriving,
  not on the watchlist" at messages that are stored but never reported (for
  routine messages that is how it should be). Below the list: what arrives
  that is on neither list. The page also says when nothing at all arrives from
  one kind of sender, when the Windows log name cannot be read, and which
  Linux senders send no audit records (the audit syslog plugin is off there).
- **Audit rules**: the rules and correlations in `watchlist.json` (the watchlist), with what each
  matches, its threshold, NIST controls and sources. "Test a message": paste a
  syslog line, or a message from Search with its event ID, to see which rules
  it matches, the account and address they would record, and whether it counts
  toward an alert. "Try on stored messages" runs a rule, or a draft (event IDs
  and/or a pattern), over the last 1 to 48 hours of stored messages and shows
  how often it would have matched. Nothing is changed: rules are edited in
  `watchlist.json` on the server. If that file has a mistake, live alerts keep
  using the last good version and the page shows the mistake.
- **Live**: new messages as they arrive, with filters. Live and Search show a
  sender's name when it has one; a message's panel has the full text, "Copy",
  what the sender sent around it, and "Search this sender".
- **Understanding a message.** A message's panel says in words what it means
  ("A logon failed, over the network. Here: wrong password"), with what is worth
  checking, its fields laid out by name, and the watchlist rules it matches. It
  knows the common Windows security events, SSH, sudo and account changes on
  Linux, and login and configuration lines from Cisco devices; anything else
  shows as it came. In lists, a known Windows event shows as one plain line
  (Search, "Columns", to switch that off). This is reading help only: reports
  and alerts never use it.
- **An alert's timeline.** An alert's panel lists its messages in order, with
  the time between them and which ones led up to the pattern and which
  completed it.
- **Click a value.** An address, account, hostname or event ID anywhere in the
  console opens a small menu: search for it, open the sender's page, or copy it.
- **Jump box.** Ctrl+K opens a box that goes to a page, a sender or a saved
  search, or searches the messages for what was typed.
- **Saved searches.** On Search, "Save this search" keeps the filters under a
  name, for your account on any computer; "Recent" lists the last searches run
  in this browser. Above the results, a chart shows the matches over time: drag
  across it to zoom into that period.
- **Guided review.** On a weekly packet, "Start the guided review" walks through
  it in four steps: log integrity, collection gaps, each finding with the action
  taken, and sign-off. Progress is kept as you go and can be picked up later, or
  by another reviewer. The sign-off record holds the note and every action
  written; "Logbook items with the actions taken" downloads them as CSV.
- **Since you last looked.** The Overview opens with what changed since your
  last visit (new alerts, senders gone quiet, reports ready, failed backups,
  failed console sign-ins) until "Got it" is pressed. Clicking the Health card
  shows what to do about each problem, with the commands to run.
- **Wall display.** "Wall display" on the Overview (or the address ending
  `#/wall`) shows the main numbers in large type for a monitor on the wall,
  refreshing every 30 seconds. It keeps itself signed in for as long as
  `Api:SessionHours` allows (12 hours by default); after that someone signs in
  again. Use a Viewer account for it.
- **Also:** the browser tab shows the open-alert count; acknowledging an alert
  offers "Undo" for a few seconds (your own acknowledgement, within 10 minutes;
  both are in the audit log); senders can carry a group, owner, location and
  note, and be filtered by group; Settings has compact or roomy rows; hover a
  NIST control or a term such as "overdue" for what it means.
- In every list, click a column heading to sort by it (again to reverse, a third
  time for the original order). Rows can be reached with Tab, moved between
  with the arrow keys and opened with Enter; Esc closes a panel and returns to
  the row.
- Every page has its own address (for example `https://<server>:8443/#/alerts`),
  so the browser's back button and bookmarks work, and signing in again after a
  reload returns to the same page.
- **Routing**, in the Admin menu while routing is on (routing rules, and Import Kiwi backup),
**System log** (sign-ins, rule and user changes, acknowledgements, sign-offs and
sender names; filter by words and category, with successful sign-ins hidden
unless asked for), **Users** (Admin, Operator,
Viewer accounts; an account can be disabled or given another role without
changing its password, and the last enabled Admin cannot be disabled, demoted
or deleted), **Settings** (this browser's theme, light or dark, and whether
times show in local time or UTC; the session; "Change my password", for every
user; keyboard shortcuts; and, for
admins, every setting in effect with passwords and secrets shown only as set or
not, and when the console certificate expires). Errors and warnings are tinted
in message lists; filters are remembered per browser; press `?` for keyboard
shortcuts. A session lasts an hour (`Api:TokenMinutes`); five minutes before it
ends the console offers "Stay signed in", for up to 12 hours after signing in
(`Api:SessionHours`). Plain http is refused except on the server
itself (127.0.0.1); five wrong passwords lock an account for a while.

**Alerts and routing rules: which does what.** The watchlist and the real-time
alerts (e-mail, Witness Notifier) are for security detection: failed logins,
lockouts, privileged changes. Routing rules (the Rules screen) are for doing
things with messages: forwarding, writing extra log files, running collectors.
Give a routing rule an e-mail action only for operational messages the watchlist
does not cover, so the same event is never e-mailed twice. Routing rules run
their actions in the background, at most 60 a minute per rule unless the rule
sets its own flood limit, and a full queue drops (and counts) rather than slow
down collection. Routing and SNMP traps are off until `Routing:Enabled` and
`Snmp:Enabled` are set to true.

## Setting up backups (once)

Every night Witness takes a compressed base backup, and PostgreSQL copies every
change (WAL) to the backup folder within 15 minutes, so the database can be
brought back to any minute. Every Sunday Witness restores the newest backup into
a temporary copy, checks it is identical to the live database, deletes it, and
e-mails the result.

Choose the folder first: in `appsettings.json` set `Backup:Directory` (default
`D:\WitnessBackup`; a different disk from the database is better). It needs
room for about 15 nights of compressed backups and, for the weekly test, one
full uncompressed copy of the database. Then, PowerShell as administrator:

    cd C:\SyslogV2
    .\SyslogServer.exe backup setup

It asks for the `postgres` password once, then: creates the folders and their
permissions, allows the backup connection in `pg_hba.conf` (keeping the old
file), creates the backup role with a generated password that it stores in
`appsettings.json`, turns WAL archiving on, restarts PostgreSQL (a few seconds;
Witness spools meanwhile), checks everything, takes the first backup, runs the
first restore test, and restarts Witness so the schedule starts. It should end
with PASSED. `.\SyslogServer.exe backup list` shows the backups later.

## The weekly review

The weekly packet is made on the morning of the **weekly audit day** (06:30,
e-mailed and saved in `D:\SyslogV2\reports\weekly`) and covers the seven days
before it, so it is ready for the audit. The audit day is Monday unless
changed: in the console, on the Settings page under "Reports and e-mail", or

    .\SyslogServer.exe report audit-day          shows it, and when the next packet is due
    .\SyslogServer.exe report audit-day Wed      changes it (as administrator)

Either way the running service picks it up within a minute; no restart.

With Wednesday, packets cover Wednesday to Tuesday. After a change, one packet
is made straight away for the seven days before the last new audit day, so no
day falls between the old packets and the new ones; it overlaps the last old
packet by a few days. Packets on a day other than Monday carry the day in their
name (`weekly_2026-W50-Wed.html`). The choice is kept in
`D:\SyslogV2\site-settings.json` and wins over `Reports:WeeklyDay` and
`Reports:WeeklyAt` in `appsettings.json`. The console shows the audit day on
Reports and Overview.

The packet opens with:
- **Logbook entry**: every field for the logbook, filled in, in the logbook's
  order (period, systems, events reviewed, integrity, gaps, findings, items
  needing action, report and its SHA-256), with blank lines for the reviewer.
  The same lines are at the top of the e-mail, and a row is added to
  `logbook.csv` every week. The labels and their order are set in
  `appsettings.json`, `Reports:Logbook`, to match your logbook.
- **Logbook items**: one row per incident, in time order: when, system,
  account, source address, what happened, count, NIST control, and a blank
  "Action taken" column. Failed logons are one row per run: 3 or more for one
  account within 60 minutes, noting a lockout or a successful logon that
  followed. Also in `logbook_items_<week>.csv`. The daily report has the same
  table for its day.

After the review, sign it off in the console (Reports, "Sign off this week"), or
on the server (either way it is the AU-6 record, in the tamper-evident audit
log):

    .\SyslogServer.exe review sign --by "Your Name"

`.\SyslogServer.exe review` lists the packets and who signed each. A packet not
signed within 7 days raises a health alert, and the next packet shows it.

## Per-host log files

As the old server does, Witness keeps one text file per sender per day:
`D:\SyslogV2\hostlogs\<host>\syslog_YYYY-MM-DD.log`, in the same line format
(time, severity, facility, program: message). They are written from the
database every 5 minutes; an hour after midnight each day's files are rewritten
in full (late messages included), sealed with a SHA-256 manifest in `_manifest`
(recorded in the audit log), gzipped after 7 days, and deleted after 730 days.
Host names come from `Hosts:Aliases` (imported from the old server), then the
name in the messages, then DNS. To write files for days before 0.6.0:

    .\SyslogServer.exe hostlogs seal 2026-12-05 2026-12-14

## Restoring the database (only after a failure)

Make the restored data folder first; this changes nothing:

    .\SyslogServer.exe backup prepare-restore D:\PostgreSQL\data-restored

or, to go back to just before a moment (for example before something was
deleted), in local time:

    .\SyslogServer.exe backup prepare-restore D:\PostgreSQL\data-restored --until "2026-12-08 16:08"

Then swap it in:

1. `Stop-Service SyslogServerV2`, then stop PostgreSQL (`Stop-Service postgresql-x64-18`).
2. Rename the live data folder (for example `data` to `data-broken`), and
   rename `data-restored` to `data`. Keep `data-broken` until all is well.
3. Give PostgreSQL's service account the folder (as `backup setup` reported it,
   normally `NT AUTHORITY\NetworkService`):
   `icacls D:\PostgreSQL\data /grant "NT AUTHORITY\NetworkService:(OI)(CI)F" /T`
4. Start PostgreSQL. It replays the archived WAL (watch its log folder) and
   then opens. `.\SyslogServer.exe check`, then `Start-Service SyslogServerV2`.
5. Take a fresh base backup at once: `.\SyslogServer.exe backup now`.

Rehearsed in the lab: restoring to 16:08 gave exactly the 254,581 messages
stored before 16:08 and none of the 500 that came after, with the integrity
chain intact.

## 1. Install PostgreSQL 18 (skip if done)

Run the EDB installer as administrator: data directory on a drive with room
for two years of logs, a postgres password you store safely, port 5432, no
Stack Builder. Then in the data folder's `postgresql.conf`:

    listen_addresses = 'localhost'
    shared_buffers = 2GB
    max_wal_size = 8GB
    checkpoint_timeout = 15min
    wal_compression = on

and in `pg_hba.conf` keep only the `127.0.0.1/32` and `::1/128` lines
(`scram-sha-256`). Restart the "postgresql-x64-18" service.

## 2. Put the program in place

(This section is for a first installation only. To upgrade an installed Witness,
do not copy files: use the upgrade command at the top of this file.)

Unzip `witness_0.18.6.zip` anywhere. It contains one folder,
`witness_0.18.6`. Copy **the contents of that folder** into `C:\SyslogV2`,
so that you have `C:\SyslogV2\SyslogServer.exe` (not one folder deeper).

Upgrading from 0.3.0: copy the new files over the old ones, but keep your
edited `appsettings.json` and add the new `Compare` section to it from the new
file (or start from the new file and put your password back in).

`C:\SyslogV2` holds the program and settings. `D:\SyslogV2` is where it keeps
its data (status, logs, spool, comparison reports); it creates that itself.

## 3. Create the database

PowerShell **as administrator**, in `C:\SyslogV2`:

    $psql = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
    & $psql -U postgres -f schema\000_roles_and_database.sql
    & $psql -U postgres -d syslog -f schema\001_schema.sql
    & $psql -U postgres -d syslog -f schema\002_reports.sql
    & $psql -U postgres -d syslog -f schema\004_review.sql
    & $psql -U postgres -d syslog -f schema\005_alerts.sql
    & $psql -U postgres -d syslog -f schema\010_routing.sql
    & $psql -U postgres -d syslog -f schema\011_system_event.sql
    & $psql -U postgres -c "\password syslog_writer"
    & $psql -U postgres -c "\password syslog_reader"

## 4. Settings

Open `C:\SyslogV2\appsettings.json` in Notepad and replace `CHANGE_ME` with the
syslog_writer password. Leave the ports as shipped (UDP 5514, TCP 5468) while
the old server is running. `Compare:OldDatabase` points at the old server's
database (`D:\Syslog_Server\SyslogServer\syslog.db`); it is only ever read.

    .\SyslogServer.exe check

Every line should say PASS, ending with "Ready."

## 5. Tests

    .\SyslogServer.exe selftest

Expect `28/28 passed`. Safe on a live server: no network, no database.

    .\SyslogServer.exe replay

Reads a spread of real messages from the last 3 days of the old server's
database (read-only) and runs them through the new parser. Takes a few
minutes on a big database. The report (also saved under
`D:\SyslogV2\compare`) masks names, users and addresses: send it back.

The load test, with the new server running in a window (`.\SyslogServer.exe`):

    .\SyslogServer.exe loadtest

It first checks that its test traffic reaches THIS server's own service, and
stops without sending anything if not. The default is gentle (2 million per
hour for one minute), safe beside the live server. `loadtest full` adds a
5,000-per-second burst and a maximum-rate run: only outside working hours.
Stop the window with Ctrl+C afterwards.

Do not run `verify-db` here: it is for a test database, and this one is about
to hold real logs.

## 6. Reset the database

The load test leaves rows tagged LOADTEST. Start clean:

    & $psql -U postgres -c "DROP DATABASE syslog"
    & $psql -U postgres -f schema\000_roles_and_database.sql
    & $psql -U postgres -d syslog -f schema\001_schema.sql
    & $psql -U postgres -d syslog -f schema\002_reports.sql
    & $psql -U postgres -d syslog -f schema\004_review.sql
    & $psql -U postgres -d syslog -f schema\005_alerts.sql
    & $psql -U postgres -d syslog -f schema\010_routing.sql
    & $psql -U postgres -d syslog -f schema\011_system_event.sql

and set the two passwords again (end of step 3).

## 7. Install the service

PowerShell as administrator, in `C:\SyslogV2`:

    .\SyslogServer.exe install

One line per step. It registers the "Witness Syslog Server" service (service name SyslogServerV2) (automatic
start, restart on failure, running as the low-privilege `NT SERVICE\SyslogServerV2`
account), gives that account write access to `D:\SyslogV2` only, locks
`appsettings.json` to administrators and the service, opens UDP 5514 and
TCP 5468 in Windows Firewall, registers with the event log, schedules the
daily comparison at 06:10, and starts the service.

Check: `Get-Service SyslogServerV2` says Running, and
`D:\SyslogV2\status.json` updates every 5 seconds.
`.\SyslogServer.exe send-test 127.0.0.1 udp 5514` sends four test messages.

## 8. Dual-send: add the new server as a second destination

Every sender keeps sending to the old server exactly as now, and ALSO sends to
this machine's address on the new ports. Start with the RHEL box; add the
others once its comparison looks clean.

- RHEL (rsyslog): a second forwarding action to `SERVER_IP` TCP 5468 with its
  own disk-assisted queue (`queue.type="LinkedList"`), placed beside the
  existing forwarding action, plus
  `semanage port -a -t syslogd_port_t -p tcp 5468` so SELinux allows the port.
- Windows (NXLog): see "Windows events from NXLog" below.
- Cisco and other network devices: a second `logging host SERVER_IP
  transport udp port 5514`.

### Windows events from NXLog

Witness reads the tab-separated line the site's `nxlog.conf` builds
(`MSWinEventLog`, severity, log, record number, time, event ID, source...) in
full: event number, log name, source, computer, account and address. It also
reads NXLog's JSON output. NXLog's plain syslog formats (`to_syslog_bsd`,
`to_syslog_ietf`) are no use to the Windows rules: the first carries no event
number at all.

The `nxlog` folder of this release adds Witness as a second destination without
changing the existing output to the old server:

- `nxlog-witness.conf` has its own input, output and route. It sends more than
  the old server gets: the Application, Setup, Defender, Firewall, AppLocker,
  code-integrity, Windows Update, device (Kernel-PnP) and Remote Desktop client
  logs as well as Security and System; event 4663 for removable storage only;
  and the real result of each event as "Audit Success" or "Audit Failure". It
  stays on UDP, because the description is sent with its line breaks.
- `add-witness-to-nxlog.ps1` installs it. Copy the `nxlog` folder to the
  machine and, in PowerShell as administrator, in that folder:

      powershell -ExecutionPolicy Bypass -File .\add-witness-to-nxlog.ps1
      powershell -ExecutionPolicy Bypass -File .\add-witness-to-nxlog.ps1 -Server SERVER_IP

  The first form is for this server, the second for every other machine. The
  script works on the machine it is run on (it changes that machine's NXLog
  and restarts that machine's NXLog service), so it is run once on each. The
  folder can sit on a file share and be run from there.

  It leaves out the logs a machine does not have, adds one `include` line to
  `nxlog.conf` (the original is kept as `nxlog.conf.before-witness`), has NXLog
  check the result, and restarts the NXLog service. If NXLog objects or does
  not start, it puts everything back. `-Remove` undoes it. Restarting NXLog
  loses nothing: it carries on from where it stopped reading.

Try it on one machine first, look at `C:\Program Files\nxlog\data\nxlog.log`,
and check the Windows tab of Event coverage in the console a few minutes later.

## 9. The daily comparison

Runs by itself at 06:10 for the day before. To run it by hand:

    .\SyslogServer.exe compare              yesterday
    .\SyslogServer.exe compare 2026-12-09   one day
    .\SyslogServer.exe compare 7            each of the last 7 days

Reports: `D:\SyslogV2\compare\reports\compare_<day>.txt`, and `history.csv`
with one line per day. Each report ends with "Matching days in a row: N of 30
needed for cutover". A sender shows NOT SENDING TO NEW until step 8 is done
for it, and a day with such a sender does not count; MISSING ON NEW is the one
to chase.

Witness may be sent more than the old server (step 8 does that for Windows).
What only Witness receives is left out of the count, so a loss cannot hide
behind it: `Compare:OldWindowsLogs` in `appsettings.json` names the Windows
logs the old server is sent, and `Compare:OldWindowsDroppedEvents` the event
numbers its forwarder drops. Both are shipped to match the site's `nxlog.conf`;
change them if that file changes. The report says how many events were left
out. Messages from this server itself (127.0.0.1) are never compared.

## Cutover (later, after 30 matching days)

Stop the old service; in `appsettings.json` set UDP to 514 and TCP to 1468
(and 601 if used); `.\SyslogServer.exe uninstall`, then `install` again so the
firewall rules follow the new ports; remove the second destination from the
senders. Detailed steps will come with the cutover release.

## Where things are

| What | Where |
| --- | --- |
| Program and settings | `C:\SyslogV2` |
| Status (every 5 s) | `D:\SyslogV2\status.json` |
| Service log (daily files, 90 days) | `D:\SyslogV2\logs` |
| Errors and warnings | also Event Viewer, Windows Logs, Application, source SyslogServerV2 |
| Comparison and replay reports | `D:\SyslogV2\compare` |
| Daily reports and weekly audit packets (kept 730 days) | `D:\SyslogV2\reports` |
| Per-host daily log files and their SHA-256 manifests | `D:\SyslogV2\hostlogs` |
| Web console: users, token signing key, sign-in state, certificate | `D:\SyslogV2\users.json`, `api-signing.key`, `login-throttle.json`, `console.pfx` and `console.cer` |
| Sender names set in the console | `D:\SyslogV2\host-aliases.json` |
| Console conveniences: saved searches, last visits, sender groups and notes, guided-review progress | `D:\SyslogV2\console-state.json` |
| Alerts for Witness Notifier (updated every 10 s) | `D:\SyslogV2\alerts.json` |
| Health (current problems, updated every minute) | `D:\SyslogV2\health.json` |
| Backups: base backups, WAL archive, restore test | `Backup:Directory` (default `D:\WitnessBackup`): `base`, `wal`, `restore-test` |
| Watchlist rules (edit to tune) and the readable list | `C:\SyslogV2\watchlist.json`, `WATCHLIST.md` |
| Spool (only while the database is down) | `D:\SyslogV2\spool` |
| Rows the database refused (kept, never deleted) | `D:\SyslogV2\spool\quarantine` |

## Commands

| Command | What it does |
| --- | --- |
| `SyslogServer.exe` | Runs in this window (Ctrl+C stops it cleanly) |
| `check` | Settings, database connection, folders, certificate |
| `selftest` | Parser, framing, masking, 4,941-message golden corpus |
| `replay [days]` | Old server's real messages through the new parser (read-only) |
| `compare [day or N]` | Old versus new, per sender |
| `send-test [host] [udp/tcp/tls] [port] [count]` | Sends test messages |
| `loadtest [full]` | Load test against the running service, after checking it is ours |
| `verify-db "<admin>" ["<reader>"]` | Storage tests, for a TEST database only |
| `report daily [YYYY-MM-DD]` | Makes (or re-makes) a day's report; yesterday if no date |
| `report weekly [a date in the week]` | Makes the weekly audit packet; last week if no date |
| `report due` | Makes every report that is due and missing, as the service does |
| `report audit-day [Mon..Sun]` | Shows the day of the weekly audit, or changes it (the weekly packet is made that morning) |
| `... --no-email` | Add to any `report` command to save without e-mailing |
| `test-email` | Sends one test message and shows each step |
| `watchlist` | Checks `watchlist.json` and writes `WATCHLIST.md` |
| `upgrade` | (as administrator, from the unzipped new release) the whole upgrade |
| `alerts [N]` / `alerts open` | Recent alerts / the unacknowledged ones |
| `alerts ack <id or all> --by "Name" [--note "text"]` | Acknowledges alerts (audit log) |
| `alerts test` | A test alert: stored, e-mailed, shown by the Notifier |
| `console setup [--port 8443]` | (as administrator, once) the web console: certificate, firewall, first admin |
| `notifier install` / `notifier uninstall` | (as administrator) Witness Notifier at sign-in for every user |
| `review` | Weekly packets and who signed each off |
| `review sign --by "Name" [--note "text"]` | Records the review of the oldest unsigned packet (AU-6) |
| `hostlogs` | Per-host log files: status |
| `hostlogs seal <from> [<to>]` | Writes those days' files in full from the database |
| `health` | Runs the health checks once and lists any problem |
| `backup setup` | (as administrator, once) everything backups need, then the first backup and restore test |
| `backup check` | Everything backups depend on, one line each |
| `backup now` | Takes a base backup now |
| `backup test-restore` | Restores the newest backup into a temporary copy and checks it |
| `backup list` | Backups on disk, recent runs, the WAL archive |
| `backup prepare-restore <folder> [--until "yyyy-MM-dd HH:mm"]` | Builds a restored data folder for a real restore |
| `install` / `uninstall` | The Windows service, firewall rules and daily comparison |
| `version` | Version |
