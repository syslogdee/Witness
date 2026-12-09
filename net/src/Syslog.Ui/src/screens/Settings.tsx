import { useEffect, useState } from "react";
import { gql } from "../api/client";

interface ServiceInfo { version: string; machine: string; utcNow: string; }

export function Settings() {
  const [info, setInfo] = useState<ServiceInfo | null>(null);

  useEffect(() => {
    gql<{ service: ServiceInfo }>(`{ service { version machine utcNow } }`)
      .then((d) => setInfo(d.service))
      .catch(() => setInfo(null));
  }, []);

  return (
    <div className="h-full overflow-auto p-4">
      <div className="grid gap-3 md:grid-cols-2 max-w-4xl">
        <Card title="Service">
          <Row k="Version" v={info?.version ?? "—"} />
          <Row k="Machine" v={info?.machine ?? "—"} />
          <Row k="Server time (UTC)" v={info ? new Date(info.utcNow).toISOString() : "—"} />
        </Card>
        <Card title="Ingest">
          <Row k="UDP syslog" v="configured in appsettings.json" />
          <Row k="TCP syslog" v="configured in appsettings.json" />
          <Row k="TLS syslog" v="configured in appsettings.json" />
          <Row k="SNMP traps" v="see Listen:Snmp" />
        </Card>
        <Card title="Routing">
          <Row k="Rules" v="managed on the Rules tab" />
          <Row k="Catalog" v="routes.json (hot-reloaded)" />
        </Card>
        <Card title="Storage & retention">
          <Row k="Database" v="PostgreSQL (syslog schema)" />
          <Row k="Retention" v="configured in appsettings.json" />
        </Card>
      </div>
      <p className="text-[11px] text-dim mt-4">
        Settings are read from appsettings.json and the database. Editing them from the UI is on the roadmap.
      </p>
    </div>
  );
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="card p-4 space-y-2">
      <div className="font-semibold text-[13px] mb-1">{title}</div>
      {children}
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between gap-4 text-[12px]">
      <span className="text-dim">{k}</span>
      <span className="text-right">{v}</span>
    </div>
  );
}
