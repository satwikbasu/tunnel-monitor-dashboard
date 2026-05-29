import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useRefresh } from "../context/RefreshContext";

export type StreamState = "connecting" | "open" | "error";

// Opens an SSE connection to the backend and writes pushed events straight into
// the React Query cache, so panels re-render live without polling or a page reload.
// Reconnects whenever the requested push interval changes.
export function useEventStream(): StreamState {
  const queryClient = useQueryClient();
  const { intervalMs } = useRefresh();
  const [state, setState] = useState<StreamState>("connecting");

  useEffect(() => {
    const seconds = Math.max(2, Math.round(intervalMs / 1000));
    const es = new EventSource(`/api/stream?interval=${seconds}`);

    setState("connecting");
    es.onopen = () => setState("open");
    es.onerror = () => setState("error"); // EventSource auto-reconnects

    const apply = (key: unknown[]) => (e: MessageEvent) => {
      try {
        queryClient.setQueryData(key, JSON.parse(e.data));
      } catch {
        /* ignore malformed frame */
      }
    };

    es.addEventListener("status", apply(["status", "parsed"]));
    es.addEventListener("history", apply(["history"]));
    es.addEventListener("healthcheck", apply(["healthcheck"]));

    return () => es.close();
  }, [queryClient, intervalMs]);

  return state;
}
