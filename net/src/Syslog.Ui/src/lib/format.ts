
export const SECTIONS = ["Subject", "New Logon", "Account For Which Logon Failed", "Account That Was Locked Out", "Target Account", "Target Computer", "Member", "Group",
  "Network Information", "Process Information", "Failure Information", "Detailed Authentication Information", "Logon Information", "Additional Information",
  "Creator Subject", "Target Subject", "Service Information", "Object", "Access Request Information", "New Account", "Attributes", "Task Information", "Privileges"];
export const LABELS = ["Security ID", "Account Name", "Account Domain", "Logon ID", "Logon Type", "Logon GUID", "Workstation Name", "Source Network Address", "Source Port",
  "Client Address", "Client Port", "Caller Computer Name", "Caller Process Name", "Process Name", "New Process Name", "Process Command Line", "Process ID",
  "Failure Reason", "Status", "Sub Status", "Error Code", "Failure Code", "Result Code", "Logon Process", "Authentication Package", "Package Name (NTLM only)",
  "Group Name", "Group Domain", "Service Name", "Service File Name", "Service Type", "Service Start Type", "Service Account", "Task Name", "Object Name", "Object Type",
  "Accesses", "Access Mask", "Privileges", "Logon Account", "Source Workstation", "Ticket Options", "Pre-Authentication Type", "SAM Account Name", "Share Name"];

/** One line of a message laid out for reading. */
export type Line =
  | { t: "text"; text: string }
  | { t: "head"; text: string }
  | { t: "field"; label: string; value: string; indent: boolean };
export interface HeaderField { label: string; value: string; pivot?: "event" | "host" | "account" }
export interface Formatted { kind: "windows" | "audit" | "cisco" | "text"; header: HeaderField[]; lines: Line[]; tag?: string }

const EVENT_TYPE = /^(Audit Success|Audit Failure|Success Audit|Failure Audit|Success|Failure|Information|Informational|INFO|Warning|WARNING|Error|ERROR|Critical|CRITICAL|Verbose|VERBOSE|N\/A)$/;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const KNOWN = [...SECTIONS, ...LABELS].sort((a, b) => b.length - a.length).map(esc).join("|");
// A label is a known Windows label or heading, or any short capitalised phrase followed by a colon and a tab
// (Windows writes "Label:<tab><tab>value"; the tabs survive when the line breaks are folded into spaces).
// A known label or heading ends with a colon and a space or tab. Any other label must look like words
// ("Caller Process ID") and either be followed directly by a tab or start a line of its own (a tab before it),
// so values such as CORP or WS01 are never taken for labels.
const WORDS = "[A-Z][a-z]+(?: (?:[A-Z][A-Za-z]*|[a-z]+|\\([A-Za-z ]+\\))){0,5}";
const TOKEN = new RegExp(`(?:^|\\s)(?:(${WORDS}):(?=\\t)|(${KNOWN}):(?=\\s|$)|(?<=\\t)(${WORDS}):(?=\\s))`, "g");

/** A Windows description ("An account failed to log on. Subject: Security ID: ...") as a summary, headings and label/value lines. */
export function windowsLines(desc: string): Line[] {
  const text = desc.replace(/\s+$/, "");
  const marks = [...text.matchAll(TOKEN)].map((m) => ({ name: (m[1] ?? m[2] ?? m[3])!, at: m.index, start: m.index + m[0].length, tab: m[0].startsWith("\t") }));
  // Windows indents the fields under a heading with a tab, which survives when line breaks are folded away;
  // without tabs (some forwarders replace them), a field belongs to the last heading.
  const tabs = text.includes("\t");
  const lines: Line[] = [];
  const lead = text.slice(0, marks[0]?.at ?? text.length).trim();
  if (lead) lines.push({ t: "text", text: lead.replace(/\s+/g, " ") });
  let inSection = false;
  for (let i = 0; i < marks.length; i++) {
    const m = marks[i]!;
    const raw = text.slice(m.start, marks[i + 1]?.at ?? text.length);
    const value = raw.replace(/\t+/g, " ").replace(/\s+/g, " ").trim();
    if (value === "" && (SECTIONS.includes(m.name) || i + 1 < marks.length)) {
      lines.push({ t: "head", text: m.name });
      inSection = true;
      continue;
    }
    // A long run of prose after a value is a closing paragraph ("This event is generated when ..."), not part of the value.
    const para = value.match(/^(\S+(?: \S+){0,6}?) ((?:This|The|A|An|It|These|Note)\b.{40,})$/);
    if (para && /[.:]$/.test(para[2]!.trim())) {
      lines.push({ t: "field", label: m.name, value: para[1]!, indent: tabs ? m.tab : inSection });
      lines.push({ t: "text", text: para[2]! });
      inSection = false;
      continue;
    }
    lines.push({ t: "field", label: m.name, value, indent: tabs ? m.tab : inSection });
  }
  return lines;
}

/** Linux audit records: "type=X msg=audit(...): a=b c="d" msg='e=f g=h'" as one field per pair. Text that is not a pair is kept as text, in place. */
function auditLines(body: string, indent = false): Line[] {
  const lines: Line[] = [];
  const re = /(\w[\w-]*)=('([^']*)'|"([^"]*)"|\S+)/g;
  let at = 0;
  for (const m of body.matchAll(re)) {
    const gap = body.slice(at, m.index).trim();
    if (gap) lines.push({ t: "text", text: gap });
    at = m.index + m[0].length;
    const key = m[1]!;
    if (key === "msg" && m[3] !== undefined) {
      lines.push({ t: "head", text: "Message" });
      lines.push(...auditLines(m[3], true));
      continue;
    }
    lines.push({ t: "field", label: key, value: m[3] ?? m[4] ?? m[2]!, indent });
  }
  const tail = body.slice(at).trim();
  if (tail) lines.push({ t: "text", text: tail });
  return lines;
}

/** Lays a stored message out for reading. The original text is untouched; this only decides where lines break. */
export function formatMessage(message: string): Formatted {
  const tab = message.indexOf("MSWinEventLog\t");
  if (tab >= 0) {
    const f = message.slice(tab).split("\t");
    const snare = EVENT_TYPE.test((f[9] ?? "").trim());           // NXLog and Snare have a SID-type field before the event type
    const at = snare ? 9 : 8;
    const header: HeaderField[] = ([
      { label: "Log", value: f[2] ?? "" },
      { label: "Event ID", value: f[5] ?? "", pivot: "event" },
      { label: "Source", value: f[6] ?? "" },
      { label: "Type", value: f[at] ?? "" },
      { label: "Computer", value: f[at + 1] ?? "", pivot: "host" },
      { label: "Category", value: f[at + 2] ?? "" },
      { label: "Account", value: f[7] ?? "", pivot: "account" },
      ...(snare ? [{ label: "SID type", value: f[8] ?? "" }] : []),
      { label: "Written", value: f[4] ?? "" },
      { label: "Record", value: f[3] ?? "" },
      { label: "Criticality", value: f[1] ?? "" },
    ] satisfies HeaderField[]).filter((h) => h.value.trim() !== "");
    return { kind: "windows", header, lines: windowsLines(f.slice(at + 3).join("\t")) };
  }
  const audit = message.match(/^(.*?)type=(\S+) msg=audit\(([^)]*)\):\s*(.*)$/);
  if (audit) {
    const before = audit[1]!.trim();
    audit.splice(1, 1);
    const [secs, serial] = audit[2]!.split(":");
    const when = Number(secs) ? new Date(Number(secs) * 1000) : null;
    const header: HeaderField[] = [{ label: "Audit record", value: audit[1]! }];
    if (before) header.unshift({ label: "Before the record", value: before });
    if (when) header.push({ label: "Recorded", value: `${when.toLocaleString()} (audit(${audit[2]}))` });
    else header.push({ label: "Stamp", value: `audit(${audit[2]})` });
    void serial;
    const key = audit[3]!.match(/\bkey="?([^"\s]+)/);
    if (key && key[1] !== "(null)") header.push({ label: "Audit key", value: key[1]! });
    return { kind: "audit", header, lines: auditLines(audit[3]!) };
  }
  const cisco = message.match(/^(.*?)%([A-Z0-9_]+(?:-[A-Z0-9_]+)*)-(\d)-([A-Z0-9_]+):\s*(.*)$/);
  if (cisco) {
    const before = cisco[1]!.trim().replace(/:$/, "");
    cisco.splice(1, 1);
    const header: HeaderField[] = [{ label: "Facility", value: cisco[1]! }, { label: "Cisco level", value: cisco[2]! }, { label: "Message", value: cisco[3]! }];
    if (before) header.unshift({ label: "Before the tag", value: before });
    return { kind: "cisco", header,
      lines: [{ t: "text", text: cisco[4]! }], tag: `%${cisco[1]}-${cisco[2]}-${cisco[3]}` };
  }
  return { kind: "text", header: [], lines: [{ t: "text", text: message }] };
}
