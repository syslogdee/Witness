// Plain-English explanations of messages: what a Windows event ID means, what the common Linux and
// network-device lines say, and the labelled fields inside a Windows event. Shown in the message panel.
// This is reading help only: the watchlist, reports and alerts never use it.

export interface Field { label: string; value: string; kind?: "account" | "ip" | "host"; note?: string; }
export interface Explained { title: string; detail?: string; check?: string; fields: Field[]; }

const WINDOWS: Record<number, [string, string?, string?]> = {
  1100: ["The event logging service shut down.", "Normal at shutdown; otherwise logging was stopped.", "Was the server restarted at that time?"],
  1102: ["The Security audit log was cleared.", "Everything recorded before this moment is gone from that server (Witness still has what was forwarded).", "Who cleared it, and was it planned?"],
  104: ["An event log was cleared.", undefined, "Who cleared it, and was it planned?"],
  4608: ["Windows is starting up."],
  4616: ["The system time was changed.", "Changed clocks make logs hard to line up.", "Was it the time service, or a person?"],
  4624: ["An account logged on successfully."],
  4625: ["A logon failed.", "Usually a wrong password; the failure reason and status say exactly why."],
  4634: ["An account logged off."],
  4647: ["A user started a logoff."],
  4648: ["A logon was attempted with explicitly given credentials.", "Someone or something used a different account's name and password (Run as, a mapped drive, a scheduled task)."],
  4656: ["A handle to an object was requested.", "A program asked to open a file, registry key or similar that is being audited."],
  4657: ["A registry value was changed."],
  4663: ["An attempt was made to access an object.", "A file, folder or registry key that is being audited was read, changed or deleted."],
  4670: ["Permissions on an object were changed."],
  4672: ["Special privileges were given to a new logon.", "The account that just logged on has administrator-level rights."],
  4673: ["A privileged service was called."],
  4688: ["A new process was started.", "A program was run; the fields show which one and by whom."],
  4689: ["A process ended."],
  4697: ["A service was installed on the system.", "New services run with high privileges and survive restarts.", "Is this software you expected to be installed?"],
  4698: ["A scheduled task was created.", "Scheduled tasks can run programs later or repeatedly.", "Is this a task you expected?"],
  4699: ["A scheduled task was deleted."],
  4700: ["A scheduled task was enabled."],
  4701: ["A scheduled task was disabled."],
  4702: ["A scheduled task was updated."],
  4703: ["A user right was adjusted."],
  4704: ["A user right was assigned."],
  4705: ["A user right was removed."],
  4706: ["A new trust was created to a domain.", "A trust lets accounts from another domain in.", "Was this trust planned?"],
  4713: ["Kerberos policy was changed."],
  4719: ["The system audit policy was changed.", "What this server records was altered: turning auditing off hides later activity.", "Who changed it, and was it planned?"],
  4720: ["A user account was created.", undefined, "Was this account requested and approved?"],
  4722: ["A user account was enabled."],
  4723: ["A user tried to change their own password."],
  4724: ["An attempt was made to reset an account's password.", "Someone else (usually an administrator) set a new password for the account."],
  4725: ["A user account was disabled."],
  4726: ["A user account was deleted."],
  4727: ["A security-enabled global group was created."],
  4728: ["A member was added to a security-enabled global group.", "Group membership grants access.", "Was this access approved?"],
  4729: ["A member was removed from a security-enabled global group."],
  4731: ["A security-enabled local group was created."],
  4732: ["A member was added to a security-enabled local group.", "For the Administrators group this grants full control of the server.", "Was this access approved?"],
  4733: ["A member was removed from a security-enabled local group."],
  4735: ["A security-enabled local group was changed."],
  4737: ["A security-enabled global group was changed."],
  4738: ["A user account was changed."],
  4739: ["Domain policy was changed."],
  4740: ["A user account was locked out.", "Too many wrong passwords in a row. The caller computer is where the attempts came from.", "Did the user mistype, or is something still using an old password?"],
  4741: ["A computer account was created."],
  4742: ["A computer account was changed."],
  4743: ["A computer account was deleted."],
  4756: ["A member was added to a security-enabled universal group.", undefined, "Was this access approved?"],
  4757: ["A member was removed from a security-enabled universal group."],
  4765: ["SID history was added to an account.", "Rare outside domain migrations; it can be used to gain another account's access.", "Is a migration under way?"],
  4766: ["An attempt to add SID history to an account failed."],
  4767: ["A user account was unlocked."],
  4707: ["A trust to a domain was removed."],
  4714: ["The encrypted-data recovery policy was changed.", "It decides who can recover files encrypted with EFS."],
  4716: ["Trusted domain information was changed.", "A trust lets accounts from another domain in.", "Was this change planned?"],
  4768: ["A Kerberos ticket (TGT) was requested.", "The first step of a domain logon. A result code other than 0x0 means the domain controller refused it."],
  4769: ["A Kerberos service ticket was requested.", "An account asked for access to a service."],
  4771: ["Kerberos pre-authentication failed.", "A domain logon failed, usually a wrong password (code 0x18)."],
  4776: ["The domain controller tried to validate an account's credentials (NTLM).", "An error code other than 0x0 means it failed."],
  4778: ["A session was reconnected to a window station.", "A Remote Desktop session was resumed."],
  4779: ["A session was disconnected from a window station.", "A Remote Desktop session was disconnected."],
  4781: ["The name of an account was changed."],
  4794: ["An attempt was made to set the Directory Services Restore Mode password.", "This password gives full access to a domain controller.", "Who did this, and why?"],
  4798: ["A user's local group membership was listed."],
  4799: ["A security-enabled local group's membership was listed."],
  4800: ["The workstation was locked."],
  4801: ["The workstation was unlocked."],
  4946: ["A Windows Firewall rule was added."],
  4947: ["A Windows Firewall rule was changed."],
  4948: ["A Windows Firewall rule was deleted."],
  4950: ["A Windows Firewall setting was changed."],
  4870: ["Certificate Services revoked a certificate."],
  4880: ["Certificate Services started."],
  4881: ["Certificate Services stopped."],
  4882: ["The security permissions for Certificate Services were changed.", "They decide who can issue and manage certificates.", "Who changed them, and was it planned?"],
  4885: ["The audit filter for Certificate Services was changed.", "It decides which certificate actions are recorded."],
  4890: ["The certificate manager settings for Certificate Services were changed."],
  4891: ["A configuration entry was changed in Certificate Services."],
  4892: ["A property of Certificate Services was changed."],
  4896: ["Rows were deleted from the certificate database."],
  4899: ["A Certificate Services template was updated.", "Templates decide what certificates can be issued and to whom.", "Was this change planned?"],
  4900: ["Certificate Services template security was updated.", "Loose template permissions are a known way to gain domain access.", "Who changed them, and was it planned?"],
  5140: ["A network share was accessed."],
  5142: ["A network share was created.", undefined, "Is this share expected, and who can reach it?"],
  5143: ["A network share was changed."],
  5144: ["A network share was deleted."],
  5376: ["Credential Manager credentials were backed up.", "Saved passwords were exported to a file.", "Who did this, and where did the file go?"],
  5377: ["Credential Manager credentials were restored from a backup."],
  6273: ["Network Policy Server denied access to a user.", "A RADIUS logon (VPN, wireless or switch) was refused."],
  6276: ["Network Policy Server quarantined a user."],
  6279: ["Network Policy Server locked the user account.", "Too many failed RADIUS logons."],
  5145: ["A network share object was checked for access."],
  5156: ["The Windows Filtering Platform allowed a connection."],
  5157: ["The Windows Filtering Platform blocked a connection."],
  6005: ["The event log service started.", "The server started up."],
  6006: ["The event log service stopped.", "The server shut down cleanly."],
  6008: ["The previous shutdown was unexpected.", "A crash, power loss or forced restart."],
  7036: ["A service started or stopped."],
  7040: ["A service's start type was changed."],
  7045: ["A new service was installed.", "New services run with high privileges and survive restarts.", "Is this software you expected to be installed?"],
};

const LOGON_TYPES: Record<string, string> = {
  "2": "at the keyboard (interactive)", "3": "over the network (a file share, for example)", "4": "as a scheduled task (batch)",
  "5": "as a service", "7": "unlocking the screen", "8": "over the network with a clear-text password",
  "9": "with different credentials for outbound connections (Run as /netonly)", "10": "by Remote Desktop", "11": "with cached credentials (no domain controller reached)",
};

const STATUS: Record<string, string> = {
  "0xc000006a": "wrong password", "0xc0000064": "the account does not exist", "0xc000006d": "bad user name or password",
  "0xc0000234": "the account is locked out", "0xc0000072": "the account is disabled", "0xc000006f": "logon outside the allowed hours",
  "0xc0000070": "logon from a workstation that is not allowed", "0xc0000071": "the password has expired", "0xc0000193": "the account has expired",
  "0xc0000224": "the password must be changed at next logon", "0xc000015b": "this logon type is not granted to the account",
  "0xc000005e": "no logon server was available", "0xc0000133": "the clocks of the computer and the domain controller differ too much",
  "0x18": "wrong password (Kerberos)", "0x6": "the account does not exist (Kerberos)", "0x12": "the account is disabled, expired or locked (Kerberos)",
  "0x17": "the password has expired (Kerberos)", "0x25": "the clocks differ too much (Kerberos)", "0x0": "success",
};

const SECTIONS = ["Subject", "New Logon", "Account For Which Logon Failed", "Account That Was Locked Out", "Target Account", "Target Computer", "Member", "Group",
  "Network Information", "Process Information", "Failure Information", "Detailed Authentication Information", "Logon Information", "Additional Information",
  "Creator Subject", "Target Subject", "Service Information", "Object", "Access Request Information", "New Account", "Attributes", "Task Information", "Privileges"];
const LABELS = ["Security ID", "Account Name", "Account Domain", "Logon ID", "Logon Type", "Logon GUID", "Workstation Name", "Source Network Address", "Source Port",
  "Client Address", "Client Port", "Caller Computer Name", "Caller Process Name", "Process Name", "New Process Name", "Process Command Line", "Process ID",
  "Failure Reason", "Status", "Sub Status", "Error Code", "Failure Code", "Result Code", "Logon Process", "Authentication Package", "Package Name (NTLM only)",
  "Group Name", "Group Domain", "Service Name", "Service File Name", "Service Type", "Service Start Type", "Service Account", "Task Name", "Object Name", "Object Type",
  "Accesses", "Access Mask", "Privileges", "Logon Account", "Source Workstation", "Ticket Options", "Pre-Authentication Type", "SAM Account Name", "Share Name"];
const SKIP = new Set(["Security ID", "Logon ID", "Logon GUID", "Process ID", "Source Port", "Client Port", "Access Mask", "Ticket Options", "Key Length", "Transited Services"]);
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const TOKEN = new RegExp(`(?:^|\\s)(${[...LABELS].sort((a, b) => b.length - a.length).map(esc).join("|")}|${SECTIONS.map(esc).join("|")}):`, "g");

/** The labelled fields of a Windows event's text, each with the section it sits under ("New Logon: Account Name"). */
export function windowsFields(text: string): Field[] {
  const marks = [...text.matchAll(TOKEN)].map((m) => ({ name: m[1]!, start: m.index + m[0].length, at: m.index }));
  const out: Field[] = [];
  let section = "";
  for (let i = 0; i < marks.length; i++) {
    const m = marks[i]!;
    const value = text.slice(m.start, marks[i + 1]?.at ?? Math.min(text.length, m.start + 300)).trim();
    if (SECTIONS.includes(m.name)) {
      if (value === "") section = m.name;      // a heading; "Privileges:" and "Object:" can also carry a value
      else if (m.name === "Privileges") out.push({ label: m.name, value });
      continue;
    }
    if (SKIP.has(m.name) || value === "" || value === "-" || value === "::" || /^S-1-0-0$/.test(value) || /^\{0{8}-/.test(value)) continue;
    const f: Field = { label: section ? `${section}: ${m.name}` : m.name, value: value.length > 260 ? value.slice(0, 260) + "…" : value };
    const lower = value.toLowerCase();
    if (m.name === "Logon Type" && LOGON_TYPES[value]) f.note = LOGON_TYPES[value];
    if (["Status", "Sub Status", "Error Code", "Failure Code", "Result Code"].includes(m.name) && STATUS[lower]) f.note = STATUS[lower];
    if (["Account Name", "Logon Account", "SAM Account Name"].includes(m.name) && !value.endsWith("$")) f.kind = "account";
    if (["Source Network Address", "Client Address"].includes(m.name)) { f.kind = "ip"; f.value = value.replace(/^::ffff:/, ""); }
    if (["Workstation Name", "Caller Computer Name", "Source Workstation"].includes(m.name)) f.kind = "host";
    out.push(f);
    if (out.length >= 16) break;
  }
  return out;
}

type Line = [RegExp, (m: RegExpMatchArray) => Explained];
const LINES: Line[] = [
  [/Failed password for (invalid user )?(\S+) from (\S+) port \d+/, (m) => ({
    title: `A password login over SSH failed for ${m[2]}.`, detail: m[1] ? "That account does not exist on this host: someone is guessing names." : "The account exists; the password was wrong.",
    fields: [{ label: "Account", value: m[2]!, kind: "account" }, { label: "From", value: m[3]!, kind: "ip" }] })],
  [/Accepted (password|publickey|keyboard-interactive\S*) for (\S+) from (\S+) port \d+/, (m) => ({
    title: `${m[2]} logged in over SSH with a ${m[1] === "publickey" ? "key" : "password"}.`,
    fields: [{ label: "Account", value: m[2]!, kind: "account" }, { label: "From", value: m[3]!, kind: "ip" }] })],
  [/Invalid user (\S+) from (\S+)/, (m) => ({ title: `An SSH login was tried for ${m[1]}, an account that does not exist on this host.`,
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "From", value: m[2]!, kind: "ip" }] })],
  [/sudo:\s+(\S+) : .*?(\d+) incorrect password attempts?.*COMMAND=(.*)$/, (m) => ({ title: `${m[1]} gave the wrong sudo password ${m[2]} time(s).`,
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "Command", value: m[3]! }] })],
  [/sudo:\s+(\S+) : user NOT in sudoers.*COMMAND=(.*)$/, (m) => ({ title: `${m[1]} tried to use sudo but is not allowed to.`, check: "Did they expect to have this access?",
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "Command", value: m[2]! }] })],
  [/sudo:\s+(\S+) : .*USER=(\S+) ; COMMAND=(.*)$/, (m) => ({ title: `${m[1]} ran a command as ${m[2]} with sudo.`,
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "Ran as", value: m[2]! }, { label: "Command", value: m[3]! }] })],
  [/pam_unix\((\S+?):auth\): authentication failure;.*?rhost=(\S*).*?user=(\S+)/, (m) => ({ title: `A login failed for ${m[3]} (${m[1]}).`,
    fields: [{ label: "Account", value: m[3]!, kind: "account" }, ...(m[2] ? [{ label: "From", value: m[2], kind: "ip" as const }] : [])] })],
  [/pam_unix\((\S+?):session\): session (opened|closed) for user (\S+)/, (m) => ({ title: `A ${m[1]} session was ${m[2]} for ${m[3]}.`,
    fields: [{ label: "Account", value: m[3]!, kind: "account" }] })],
  [/new user: name=([^,\s]+)/, (m) => ({ title: `A user account was created: ${m[1]}.`, check: "Was this account requested and approved?", fields: [{ label: "Account", value: m[1]!, kind: "account" }] })],
  [/delete user '?([^'\s]+)'?/, (m) => ({ title: `A user account was deleted: ${m[1]}.`, fields: [{ label: "Account", value: m[1]!, kind: "account" }] })],
  [/add '?([^'\s]+)'? to (?:shadow )?group '?([^'\s]+)'?/, (m) => ({ title: `${m[1]} was added to the group ${m[2]}.`, check: "Was this access approved?",
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "Group", value: m[2]! }] })],
  [/password changed for (\S+)/, (m) => ({ title: `The password of ${m[1]} was changed.`, fields: [{ label: "Account", value: m[1]!, kind: "account" }] })],
  [/AIDE found differences/i, () => ({ title: "The file-integrity check (AIDE) found files that changed.", check: "Do the changes match patching or planned work?", fields: [] })],
  [/type=(\w+) msg=audit\(/, (m) => ({ title: `A Linux audit record (${m[1]}).`, fields: [] })],
  [/Connection closed by (?:authenticating user (\S+) )?(\S+) port \d+ \[preauth\]/, (m) => ({ title: "An SSH connection was closed before logging in.",
    fields: [...(m[1] ? [{ label: "Account", value: m[1], kind: "account" as const }] : []), { label: "From", value: m[2]!, kind: "ip" }] })],
  [/%SEC_LOGIN-\d-LOGIN_FAILED.*?\[user: ([^\]]*)\].*?\[Source: ([^\]]*)\]/, (m) => ({ title: `A login to the network device failed for ${m[1] || "an unnamed user"}.`,
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "From", value: m[2]!, kind: "ip" }] })],
  [/%SEC_LOGIN-\d-LOGIN_SUCCESS.*?\[user: ([^\]]*)\].*?\[Source: ([^\]]*)\]/, (m) => ({ title: `${m[1]} logged in to the network device.`,
    fields: [{ label: "Account", value: m[1]!, kind: "account" }, { label: "From", value: m[2]!, kind: "ip" }] })],
  [/%SYS-5-CONFIG_I: Configured from (\S+) by (\S+?)(?: on (\S+))?(?: \((\S+)\))?$/, (m) => ({ title: `${m[2]} changed the device's configuration.`, check: "Was this change planned?",
    fields: [{ label: "Account", value: m[2]!, kind: "account" }, ...(m[4] ? [{ label: "From", value: m[4], kind: "ip" as const }] : [])] })],
  [/%LINK-\d-UPDOWN: Interface (\S+), changed state to (\w+)/, (m) => ({ title: `Interface ${m[1]} went ${m[2]}.`, fields: [] })],
  [/%LINEPROTO-\d-UPDOWN: Line protocol on Interface (\S+), changed state to (\w+)/, (m) => ({ title: `The line protocol on ${m[1]} went ${m[2]}.`, fields: [] })],
  [/%SYS-5-RESTART|%SYS-5-RELOAD/, () => ({ title: "The network device restarted.", check: "Was the restart planned?", fields: [] })],
];

/** What a message says, in words, with its main fields. Null when Witness has nothing to add. */
export function explain(message: string, eventId: number | null): Explained | null {
  if (eventId !== null) {
    const fields = windowsFields(message);
    const known = WINDOWS[eventId];
    if (!known && fields.length === 0) return null;
    let title = known?.[0] ?? `Windows event ${eventId}.`;
    const type = fields.find((f) => f.label.endsWith("Logon Type"));
    if ((eventId === 4624 || eventId === 4625) && type?.note) title = title.replace(/\.$/, `, ${type.note}.`);
    const why = fields.find((f) => /Sub Status|Failure Code|Result Code|Error Code/.test(f.label) && f.note && f.note !== "success") ?? fields.find((f) => f.label.endsWith("Status") && f.note && f.note !== "success");
    return { title, detail: why ? `${known?.[1] ? known[1] + " " : ""}Here: ${why.note}.` : known?.[1], check: known?.[2], fields };
  }
  for (const [re, make] of LINES) {
    const m = message.match(re);
    if (m) return make(m);
  }
  return null;
}

const FACILITIES = ["kernel", "user", "mail", "daemon", "auth", "syslog", "printer", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
  "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];
export const facilityName = (f: number | null) => (f === null ? "—" : FACILITIES[f] ?? String(f));

/** What each NIST SP 800-53 control named in the watchlist is about. */
export const NIST: Record<string, string> = {
  "AC-2": "Account Management: accounts are created, changed, disabled and removed under control.",
  "AC-2(4)": "Account Management, automated audit actions: account creation, change, enabling, disabling and removal are logged.",
  "AC-2(12)": "Account Management, monitoring for atypical use: logons at unusual times or places are noticed.",
  "AC-3": "Access Enforcement: only approved access is allowed.",
  "AC-6": "Least Privilege: accounts have only the rights their job needs.",
  "AC-6(9)": "Least Privilege, logging privileged functions: use of administrator rights is logged.",
  "AC-7": "Unsuccessful Logon Attempts: repeated failures are limited, and the account is locked.",
  "AC-17": "Remote Access: remote sessions (SSH, Remote Desktop, VPN) are controlled and monitored.",
  "AU-2": "Event Logging: the events that matter are chosen and logged.",
  "AU-3": "Content of Audit Records: each record says what, when, where, who and the outcome.",
  "AU-4": "Audit Log Storage Capacity: there is room to keep the logs.",
  "AU-5": "Response to Audit Logging Process Failures: someone is told when logging fails.",
  "AU-6": "Audit Record Review, Analysis and Reporting: the logs are reviewed on a schedule and findings reported.",
  "AU-8": "Time Stamps: clocks are right, so records line up.",
  "AU-9": "Protection of Audit Information: logs cannot be changed or deleted unnoticed.",
  "AU-11": "Audit Record Retention: logs are kept as long as required.",
  "AU-12": "Audit Record Generation: systems actually produce the chosen records.",
  "CM-3": "Configuration Change Control: changes are approved and recorded.",
  "CM-5": "Access Restrictions for Change: only authorised people can change the system.",
  "CM-6": "Configuration Settings: security settings stay as approved.",
  "CM-7": "Least Functionality: only needed software and services run.",
  "CM-11": "User-Installed Software: software installs are controlled.",
  "IA-2": "Identification and Authentication: users prove who they are.",
  "IA-4": "Identifier Management: account names are managed.",
  "MP-7": "Media Use: removable media is controlled.",
  "SC-17": "Public Key Infrastructure Certificates: certificates are issued under a controlled policy.",
  "SC-41": "Port and I/O Device Access: unused ports and devices are disabled or controlled.",
  "SI-2": "Flaw Remediation: updates and patches are installed.",
  "IA-5": "Authenticator Management: passwords and keys are managed and protected.",
  "SC-7": "Boundary Protection: traffic in and out is controlled (firewalls).",
  "SI-3": "Malicious Code Protection: anti-malware is running and current.",
  "SI-4": "System Monitoring: attacks and unusual activity are detected.",
  "SI-7": "Software, Firmware and Information Integrity: unexpected changes to files are detected.",
};

/** Console terms, for hover help. */
export const GLOSSARY: Record<string, string> = {
  overdue: "Silent for more than three times this sender's longest usual gap, and at least 2 hours.",
  stopped: "Nothing received from this sender for 7 days.",
  threshold: "Reported when the count within a time window reaches the rule's limit, for example 3 failures in 60 minutes for one account.",
  correlation: "A pattern across several rules, for example failed logons followed by a success.",
  "sign-off": "The record that a named person reviewed the weekly packet (the AU-6 review record).",
  integrity: "Every stored batch of messages is chained to the one before by a hash; a broken chain means stored logs were altered or lost.",
  cutover: "Switching the senders from the old server to Witness, after 30 days in a row where both received the same messages.",
};

const MAIN_ACCOUNT = /^(New Logon|Account For Which Logon Failed|Account That Was Locked Out|Target Account|Member|New Account): Account Name$/;
const summaries = new Map<string, string | null>();

/**
 * One line for a Windows event in a list: what happened, to which account, from where
 * ("A logon failed, over the network: bob from 10.1.2.9"). Null for anything else, which shows as it came.
 */
export function summarize(message: string, eventId: number | null): string | null {
  if (eventId === null || !WINDOWS[eventId]) return null;
  const key = `${eventId}|${message}`;
  const hit = summaries.get(key);
  if (hit !== undefined) return hit;
  const e = explain(message, eventId);
  let line: string | null = null;
  if (e) {
    const account = (e.fields.find((f) => MAIN_ACCOUNT.test(f.label)) ?? e.fields.find((f) => f.kind === "account"))?.value;
    const from = e.fields.find((f) => f.kind === "ip")?.value ?? e.fields.find((f) => f.kind === "host")?.value;
    const group = e.fields.find((f) => f.label.endsWith("Group Name"))?.value;
    line = e.title.replace(/\.$/, "").replace(/ \([^)]*\)/g, "") + (account ? `: ${account}` : "") + (group ? ` (group ${group})` : "") + (from ? ` from ${from}` : "");
  }
  if (summaries.size > 5000) summaries.clear();
  summaries.set(key, line);
  return line;
}
