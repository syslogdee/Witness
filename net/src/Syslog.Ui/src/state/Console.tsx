import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { gql } from "../api/client";

// What the server remembers for the console: this user's saved searches and last visit, and what
// each sender is (group, owner, location, note). Loaded once after signing in.

export interface SavedSearch { name: string; filters: string; }
export interface SenderInfo { address: string; group: string; owner: string; location: string; note: string; }
interface ConsoleState {
  saved: SavedSearch[];
  saveSearch: (name: string, filters: object) => Promise<void>;
  deleteSearch: (name: string) => Promise<void>;
  senderInfo: Record<string, SenderInfo>;
  reloadSenderInfo: () => void;
  /** The senders seen in the last 7 days (address and name), for the jump box and "open this sender's page". */
  senders: { address: string; name: string }[];
}
const Ctx = createContext<ConsoleState>({ saved: [], saveSearch: async () => {}, deleteSearch: async () => {}, senderInfo: {}, reloadSenderInfo: () => {}, senders: [] });
export const useConsole = () => useContext(Ctx);

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [saved, setSaved] = useState<SavedSearch[]>([]);
  const [senderInfo, setSenderInfo] = useState<Record<string, SenderInfo>>({});
  const [senders, setSenders] = useState<{ address: string; name: string }[]>([]);
  const loadSaved = useCallback(() => {
    gql<{ myConsole: { savedSearches: SavedSearch[] } }>(`{ myConsole { savedSearches { name filters } } }`)
      .then((d) => setSaved(d.myConsole.savedSearches)).catch(() => {});
  }, []);
  const reloadSenderInfo = useCallback(() => {
    gql<{ senderInfo: SenderInfo[] }>(`{ senderInfo { address group owner location note } }`)
      .then((d) => setSenderInfo(Object.fromEntries(d.senderInfo.map((s) => [s.address, s])))).catch(() => {});
  }, []);
  useEffect(() => {
    loadSaved();
    reloadSenderInfo();
    gql<{ senders: { address: string; name: string }[] }>(`{ senders(days:7){ address name } }`).then((d) => setSenders(d.senders)).catch(() => {});
  }, [loadSaved, reloadSenderInfo]);
  const saveSearch = useCallback(async (name: string, filters: object) => {
    await gql(`mutation($n:String!,$f:String!){ saveSearch(name:$n, filters:$f) }`, { n: name, f: JSON.stringify(filters) });
    loadSaved();
  }, [loadSaved]);
  const deleteSearch = useCallback(async (name: string) => {
    await gql(`mutation($n:String!){ deleteSavedSearch(name:$n) }`, { n: name });
    loadSaved();
  }, [loadSaved]);
  return <Ctx.Provider value={{ saved, saveSearch, deleteSearch, senderInfo, reloadSenderInfo, senders }}>{children}</Ctx.Provider>;
}
