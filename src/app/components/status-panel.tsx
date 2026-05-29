import { CheckCircle2, XCircle, AlertCircle, AlertTriangle } from "lucide-react";
import { formatDistanceToNow } from "date-fns";
import { useStatusParsed } from "../../lib/queries";
import { formatBytes, formatDuration } from "../../lib/format";
import { presentTunnelState } from "../../lib/tunnelState";

const TONE_TEXT = {
  up: "text-[#4caf50]",
  warn: "text-[#ff9800]",
  down: "text-[#f44336]",
} as const;
const TONE_BG = {
  up: "bg-[#4caf50]/10 border border-[#4caf50]/30",
  warn: "bg-[#ff9800]/10 border border-[#ff9800]/30",
  down: "bg-[#f44336]/10 border border-[#f44336]/30",
} as const;

export function StatusPanel() {
  const { data, isLoading, isError, error, dataUpdatedAt } = useStatusParsed();

  if (isLoading) {
    return (
      <div className="bg-[#252932] rounded-lg p-6 shadow-lg">
        <h2 className="text-xl font-semibold text-[#e8eaed] mb-4">Current Tunnel Status</h2>
        <div className="animate-pulse space-y-4">
          <div className="h-16 bg-[#1a1d23] rounded-lg" />
          <div className="grid grid-cols-2 gap-4">
            <div className="h-20 bg-[#1a1d23] rounded-lg" />
            <div className="h-20 bg-[#1a1d23] rounded-lg" />
            <div className="h-20 bg-[#1a1d23] rounded-lg" />
            <div className="h-20 bg-[#1a1d23] rounded-lg" />
          </div>
        </div>
      </div>
    );
  }

  if (isError || !data) {
    return (
      <div className="bg-[#252932] rounded-lg p-6 shadow-lg">
        <h2 className="text-xl font-semibold text-[#e8eaed] mb-4">Current Tunnel Status</h2>
        <div className="flex items-center gap-2 p-4 bg-[#f44336]/10 border border-[#f44336]/30 rounded-lg text-[#f44336]">
          <AlertCircle className="w-5 h-5" />
          <span className="text-sm">Failed to load status: {(error as Error)?.message ?? "unknown"}</span>
        </div>
      </div>
    );
  }

  // Single source of truth: data-plane probe (derived_state), not sa_up.
  const tunnel = presentTunnelState(data);
  const isUp = tunnel.healthy;
  const ikeState = data.ike_state ?? "UNKNOWN";
  const childState = data.child_state ?? "NONE";
  const establishedAt = data.established_at ? new Date(data.established_at) : null;
  const lastExecution = new Date(dataUpdatedAt);
  const avail = data.availability_24h;
  const StateIcon =
    tunnel.tone === "up" ? CheckCircle2 : tunnel.tone === "warn" ? AlertTriangle : XCircle;

  return (
    <div className="bg-[#252932] rounded-lg p-6 shadow-lg hover:shadow-xl transition-shadow">
      <h2 className="text-xl font-semibold text-[#e8eaed] mb-4">Current Tunnel Status</h2>

      <div className={`flex items-center gap-3 p-4 rounded-lg mb-6 ${TONE_BG[tunnel.tone]}`}>
        <StateIcon
          className={`w-8 h-8 ${TONE_TEXT[tunnel.tone]} ${
            tunnel.tone !== "up" ? "animate-pulse" : ""
          }`}
        />
        <div className="flex flex-col">
          <span className={`text-lg font-semibold ${TONE_TEXT[tunnel.tone]}`}>
            {tunnel.detail}
          </span>
          <span className="text-xs text-[#9aa0a6]">
            IKE {ikeState} · Child {childState}
            {data.rtt_ms != null ? ` · probe ${data.rtt_ms} ms` : ""}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 mb-6">
        <div className="bg-[#1a1d23] p-4 rounded-lg">
          <div className="text-[#9aa0a6] text-sm mb-1">IKE State</div>
          <div className="text-[#e8eaed] font-semibold">{ikeState}</div>
        </div>
        <div className="bg-[#1a1d23] p-4 rounded-lg">
          <div className="text-[#9aa0a6] text-sm mb-1">Child SA State</div>
          <div className="text-[#e8eaed] font-semibold">{childState}</div>
        </div>
        <div className="bg-[#1a1d23] p-4 rounded-lg">
          <div className="text-[#9aa0a6] text-sm mb-1">Bytes In</div>
          <div className="text-[#e8eaed] font-semibold">{formatBytes(data.bytes_in)}</div>
        </div>
        <div className="bg-[#1a1d23] p-4 rounded-lg">
          <div className="text-[#9aa0a6] text-sm mb-1">Bytes Out</div>
          <div className="text-[#e8eaed] font-semibold">{formatBytes(data.bytes_out)}</div>
        </div>
        <div className="bg-[#1a1d23] p-4 rounded-lg">
          <div className="text-[#9aa0a6] text-sm mb-1">Local IP</div>
          <div className="text-[#e8eaed] font-mono text-sm">{data.local_ip ?? "—"}</div>
        </div>
        <div className="bg-[#1a1d23] p-4 rounded-lg">
          <div className="text-[#9aa0a6] text-sm mb-1">Peer IP</div>
          <div className="text-[#e8eaed] font-mono text-sm">{data.peer_ip ?? "—"}</div>
        </div>
      </div>

      <div className="space-y-2">
        <div className="flex justify-between items-center text-sm">
          <span className="text-[#9aa0a6]">Connection:</span>
          <span className="text-[#e8eaed] font-mono">{data.connection_name ?? "—"}</span>
        </div>
        <div className="flex justify-between items-center text-sm">
          <span className="text-[#9aa0a6]">Last Refresh:</span>
          <span className="text-[#e8eaed]">
            {formatDistanceToNow(lastExecution, { addSuffix: true })}
          </span>
        </div>
        {isUp && data.uptime_seconds != null && (
          <div className="flex justify-between items-center text-sm">
            <span className="text-[#9aa0a6]">Uptime:</span>
            <span className="text-[#4caf50] font-semibold">
              {formatDuration(data.uptime_seconds)}
            </span>
          </div>
        )}
        {!isUp && (
          <div className="flex justify-between items-center text-sm">
            <span className="text-[#9aa0a6]">SAs:</span>
            <span className="text-[#f44336] font-semibold">
              {data.sa_up} up / {data.sa_connecting} connecting
            </span>
          </div>
        )}
        {establishedAt && (
          <div className="flex justify-between items-center text-xs">
            <span className="text-[#9aa0a6]">Established:</span>
            <span className="text-[#9aa0a6]">
              {establishedAt.toLocaleString()}
            </span>
          </div>
        )}
      </div>

      {avail && avail.measured_seconds > 0 && (
        <div className="mt-6 pt-4 border-t border-[#1a1d23]">
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm text-[#9aa0a6]">Last 24h reachability</span>
            <span className="text-sm font-semibold text-[#e8eaed]">
              {avail.uptime_pct != null ? `${avail.uptime_pct.toFixed(2)}%` : "—"}
            </span>
          </div>
          <div className="h-2 w-full rounded-full bg-[#1a1d23] overflow-hidden">
            <div
              className="h-full bg-[#4caf50]"
              style={{ width: `${avail.uptime_pct ?? 0}%` }}
            />
          </div>
          <div className="grid grid-cols-2 gap-4 mt-3">
            <div className="bg-[#1a1d23] p-3 rounded-lg">
              <div className="text-[#9aa0a6] text-xs mb-1">Uptime</div>
              <div className="text-[#4caf50] font-semibold">
                {formatDuration(avail.uptime_seconds)}
              </div>
            </div>
            <div className="bg-[#1a1d23] p-3 rounded-lg">
              <div className="text-[#9aa0a6] text-xs mb-1">Downtime</div>
              <div className="text-[#f44336] font-semibold">
                {formatDuration(avail.downtime_seconds)}
              </div>
            </div>
          </div>
          <div className="text-[#9aa0a6] text-xs mt-2">
            measured over {formatDuration(avail.measured_seconds)} of data-plane probes
          </div>
        </div>
      )}
    </div>
  );
}
