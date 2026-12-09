// What to do about each health problem. The commands are run in PowerShell as administrator, in C:\SyslogV2.

export interface Advice { steps: string[]; commands: string[]; }

const RULES: [RegExp, Advice][] = [
  [/status file cannot be read|has not updated its status/i, {
    steps: ["Check that the Witness service is running, and start it if it is stopped.", "If it will not stay running, the reason is in the newest file in D:\\SyslogV2\\logs and in Event Viewer (Application, source SyslogServerV2)."],
    commands: ["Get-Service SyslogServerV2", "Start-Service SyslogServerV2", ".\\SyslogServer.exe check"] }],
  [/database has been unreachable/i, {
    steps: ["Check that PostgreSQL is running, and start it if it is stopped.", "Nothing is lost meanwhile: messages wait in the disk spool and are written when the database is back."],
    commands: ["Get-Service postgresql-x64-18", "Start-Service postgresql-x64-18", ".\\SyslogServer.exe check"] }],
  [/spool file/i, {
    steps: ["This clears by itself once the database accepts writes again.", "If it keeps growing, check the database connection and the free space on the data drive."],
    commands: [".\\SyslogServer.exe check"] }],
  [/nothing at all has been received/i, {
    steps: ["Send a test message from the server itself. If it arrives, Witness is working and the senders or the network are the problem.", "Check that the senders still point at this server and that the firewall rules for UDP 5514 and TCP 5468 are in place.", "The Senders page shows which sender stopped first."],
    commands: [".\\SyslogServer.exe send-test 127.0.0.1 udp 5514"] }],
  [/default partition/i, {
    steps: ["The messages are stored and safe, but they sit outside the monthly tables, which slows searches and retention for that month.", "Note the month and pass it to whoever maintains Witness: that month's partition needs creating and the rows moving into it."],
    commands: [] }],
  [/% free|GB free|disk/i, {
    steps: ["Free space on that drive: old backups, restore-test leftovers and other large files are the usual candidates.", "Witness keeps collecting until the drive is full; after that the database and the spool both stop accepting data."],
    commands: [".\\SyslogServer.exe backup list"] }],
  [/WAL archiving is off/i, {
    steps: ["Backups cannot be rolled forward to a chosen minute until archiving is on. The backup setup turns it on and checks it."],
    commands: [".\\SyslogServer.exe backup setup"] }],
  [/WAL archiving is failing/i, {
    steps: ["Run the backup check: it shows which step fails. The usual causes are a full backup drive or changed permissions on the backup folder."],
    commands: [".\\SyslogServer.exe backup check"] }],
  [/no base backup has succeeded|base backup is .* old/i, {
    steps: ["Run the backup check to see what fails, then take a backup now."],
    commands: [".\\SyslogServer.exe backup check", ".\\SyslogServer.exe backup now"] }],
  [/restore test/i, {
    steps: ["Run a restore test by hand: it restores the newest backup into a temporary copy, compares it with the live database and says what differs.", "A failing restore test means the backups may not be usable: treat it as urgent."],
    commands: [".\\SyslogServer.exe backup test-restore"] }],
  [/sign|review/i, {
    steps: ["Open Reports and review the oldest weekly packet that is not signed off."],
    commands: [] }],
];

export function advise(problem: string): Advice {
  return RULES.find(([re]) => re.test(problem))?.[1] ?? { steps: ["Run the checks on the server: each line says what passed and what did not."], commands: [".\\SyslogServer.exe health", ".\\SyslogServer.exe check"] };
}
