import { CheckCircle2, XCircle, AlertCircle } from "lucide-react";
import { formatDistanceToNow } from "date-fns";
import { useStatusParsed } from "../../lib/queries";
import { formatBytes, formatDuration } from "../../lib/format";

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

  const isUp = data.sa_up > 0;
  const ikeState = data.ike_state ?? "UNKNOWN";
  const childState = data.child_state ?? "NONE";
  const establishedAt = data.established_at ? new Date(data.established_at) : null;
  const lastExecution = new Date(dataUpdatedAt);

  return (
    <div className="bg-[#252932] rounded-lg p-6 shadow-lg hover:shadow-xl transition-shadow">
      <h2 className="text-xl font-semibold text-[#e8eaed] mb-4">Current Tunnel Status</h2>

      <div
        className={`flex items-center gap-3 p-4 rounded-lg mb-6 ${
          isUp
            ? "bg-[#4caf50]/10 border border-[#4caf50]/30"
            : "bg-[#f44336]/10 border border-[#f44336]/30"
        }`}
      >
        {isUp ? (
          <CheckCircle2 className="w-8 h-8 text-[#4caf50]" />
        ) : (
          <XCircle className="w-8 h-8 text-[#f44336] animate-pulse" />
        )}
        <span
          className={`text-lg font-semibold ${
            isUp ? "text-[#4caf50]" : "text-[#f44336]"
          }`}
        >
          {isUp ? `${ikeState} + ${childState}` : `DOWN (${ikeState})`}
        </span>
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
    </div>
  );
}
