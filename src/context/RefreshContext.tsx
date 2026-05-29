import { createContext, useContext, useState, ReactNode } from "react";

interface RefreshState {
  // How often the backend should push updates over the SSE stream (ms).
  intervalMs: number;
  setIntervalMs: (v: number) => void;
}

const Ctx = createContext<RefreshState | null>(null);

export function RefreshProvider({ children }: { children: ReactNode }) {
  const [intervalMs, setIntervalMs] = useState(30_000);

  return (
    <Ctx.Provider value={{ intervalMs, setIntervalMs }}>{children}</Ctx.Provider>
  );
}

export function useRefresh(): RefreshState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useRefresh must be used inside RefreshProvider");
  return v;
}
