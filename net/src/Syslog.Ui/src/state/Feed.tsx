import { createContext, useContext, useState } from "react";
import { gql } from "../api/client";
import type { Message } from "../api/types";

/** A tiny cache for the live feed so switching tabs doesn't lose what's on screen. */
interface FeedState {
  messages: Message[];
  paused: boolean;
  setMessages: (m: Message[] | ((prev: Message[]) => Message[])) => void;
  setPaused: (p: boolean) => void;
}

const FeedCtx = createContext<FeedState | null>(null);

export function FeedProvider({ children }: { children: React.ReactNode }) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [paused, setPaused] = useState(false);
  return (
    <FeedCtx.Provider value={{ messages, setMessages, paused, setPaused }}>
      {children}
    </FeedCtx.Provider>
  );
}

export function useFeed(): FeedState {
  const c = useContext(FeedCtx);
  if (!c) throw new Error("useFeed outside FeedProvider");
  return c;
}

export async function fetchRecent(hostname?: string, minSeverity?: number, first = 200): Promise<Message[]> {
  const data = await gql<{ recentMessages: Message[] }>(
    `query($h:String,$s:Short,$n:Int){ recentMessages(hostname:$h, minSeverity:$s, first:$n)
       { id receivedAt sourceIp hostname facility severity appName eventId message } }`,
    { h: hostname || null, s: minSeverity ?? null, n: first },
  );
  return data.recentMessages;
}
