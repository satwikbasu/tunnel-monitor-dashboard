import { Clock, Activity } from "lucide-react";
import { useState, useEffect } from "react";
import { useHealthcheck, useStatusParsed } from "../../lib/queries";
import { presentTunnelState } from "../../lib/tunnelState";

const TONE_STYLES = {
  up: { badge: "bg-[#4caf50]/20 text-[#4caf50]", dot: "bg-[#4caf50]" },
  warn: { badge: "bg-[#ff9800]/20 text-[#ff9800]", dot: "bg-[#ff9800]" },
  down: { badge: "bg-[#f44336]/20 text-[#f44336]", dot: "bg-[#f44336]" },
} as const;

export function Header() {
  const [time, setTime] = useState(new Date());
  const health = useHealthcheck();
  const status = useStatusParsed();

  useEffect(() => {
    const timer = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const apiConnected = health.isSuccess && health.data?.status === "healthy";
  // Single source of truth: the data-plane probe (derived_state), not sa_up.
  const tunnel = presentTunnelState(status.data);
  const tone = TONE_STYLES[tunnel.tone];

  return (
    <header className="h-16 bg-[#252932] border-b border-[#1a1d23] flex items-center justify-between px-6">
      <div className="flex items-center gap-3">
        <Activity className="w-6 h-6 text-[#00bcd4]" />
        <h1 className="text-xl font-semibold text-[#e8eaed]">IPsec Tunnel Monitor</h1>
      </div>

      <div className="flex items-center gap-3">
        <div
          className={`px-6 py-2 rounded-lg font-semibold text-lg flex items-center gap-2 ${tone.badge}`}
          title={tunnel.detail}
        >
          <div
            className={`w-3 h-3 rounded-full ${tone.dot} ${
              tunnel.tone !== "up" ? "animate-pulse" : ""
            }`}
          />
          {tunnel.label}
        </div>
      </div>

      <div className="flex items-center gap-6">
        <div className="flex items-center gap-2">
          <div
            className={`w-2 h-2 rounded-full ${
              apiConnected ? "bg-[#4caf50]" : "bg-[#f44336]"
            }`}
          />
          <span className="text-sm text-[#9aa0a6]">
            {apiConnected ? "API Connected" : "API Disconnected"}
          </span>
        </div>
        <div className="flex items-center gap-2 text-[#e8eaed]">
          <Clock className="w-4 h-4" />
          <span className="font-mono text-sm">{time.toLocaleTimeString()}</span>
        </div>
      </div>
    </header>
  );
}
