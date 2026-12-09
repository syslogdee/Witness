import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { gql } from "../api/client";

// The names set for sender addresses (appsettings.json Hosts:Aliases and the Senders page).
// Live and Search show them in place of the hostname a message carries.

interface AliasState {
  aliases: Record<string, string>;
  /** The name to show for a message's sender: its alias, else the hostname in the message. */
  nameOf: (ip: string | null | undefined, hostname: string | null | undefined) => string;
  /** The addresses named exactly this (case-insensitive). */
  addressesOf: (name: string) => string[];
  reload: () => void;
}
const Ctx = createContext<AliasState>({ aliases: {}, nameOf: (_i, h) => h ?? "", addressesOf: () => [], reload: () => {} });
export const useAliases = () => useContext(Ctx);

export function AliasProvider({ children }: { children: ReactNode }) {
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const reload = useCallback(() => {
    gql<{ hostAliases: { address: string; name: string }[] }>(`{ hostAliases { address name } }`)
      .then((d) => setAliases(Object.fromEntries(d.hostAliases.map((a) => [a.address, a.name]))))
      .catch(() => { /* names are a convenience: the hostname shows instead */ });
  }, []);
  useEffect(reload, [reload]);
  const nameOf = useCallback((ip: string | null | undefined, hostname: string | null | undefined) =>
    (ip && aliases[ip]) || hostname || ip || "—", [aliases]);
  const addressesOf = useCallback((name: string) => {
    const n = name.trim().toLowerCase();
    return Object.entries(aliases).filter(([, v]) => v.toLowerCase() === n).map(([k]) => k);
  }, [aliases]);
  return <Ctx.Provider value={{ aliases, nameOf, addressesOf, reload }}>{children}</Ctx.Provider>;
}
