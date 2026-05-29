import type { DerivedState, StatusParsedResponse } from "./types";

export type StateTone = "up" | "warn" | "down";

export interface TunnelPresentation {
  state: DerivedState | "UNKNOWN";
  tone: StateTone;
  label: string; // short, for the header badge
  detail: string; // longer, for the status panel
  healthy: boolean; // true only when the data-plane probe is reachable
}

const PRESENTATION: Record<DerivedState, Omit<TunnelPresentation, "state">> = {
  OPERATIONAL: {
    tone: "up",
    label: "TUNNEL UP",
    detail: "Operational — peer reachable",
    healthy: true,
  },
  PEER_UNREACHABLE: {
    tone: "warn",
    label: "PEER UNREACHABLE",
    detail: "Tunnel established but peer unreachable",
    healthy: false,
  },
  CONNECTING: {
    tone: "warn",
    label: "CONNECTING",
    detail: "Tunnel renegotiating",
    healthy: false,
  },
  DOWN: {
    tone: "down",
    label: "TUNNEL DOWN",
    detail: "Tunnel down — no reachability",
    healthy: false,
  },
};

// Single source of truth for how a tunnel state is presented. Prefers the
// collector's data-plane derived_state; only falls back to control-plane sa_up
// when the collector is unavailable (derived_state null).
export function presentTunnelState(
  status: StatusParsedResponse | undefined
): TunnelPresentation {
  const derived = status?.derived_state ?? null;
  if (derived && PRESENTATION[derived]) {
    return { state: derived, ...PRESENTATION[derived] };
  }
  // Fallback: collector unavailable, use control-plane SA count.
  const saUp = (status?.sa_up ?? 0) > 0;
  if (saUp) {
    return {
      state: "UNKNOWN",
      tone: "warn",
      label: "TUNNEL UP?",
      detail: "Control-plane up (probe unavailable)",
      healthy: false,
    };
  }
  return {
    state: "UNKNOWN",
    tone: "down",
    label: "TUNNEL DOWN",
    detail: "No data",
    healthy: false,
  };
}
