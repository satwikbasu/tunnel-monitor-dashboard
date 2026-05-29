import { CheckCircle2, XCircle, AlertCircle, Loader2 } from "lucide-react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";
import { useState, useMemo } from "react";
import { useHistory } from "../../lib/queries";
import { HistoryExecution } from "../../lib/types";

interface HistoryEntry {
  id: string;
  timestamp: Date;
  healthy: boolean;
  derivedState: string;
  ikeState: string;
  childSaState: string;
  durationSeconds: number | null;
  avgRttMs: number | null;
  problemCount: number;
  problems: string[];
}

const STATE_LABEL: Record<string, string> = {
  OPERATIONAL: "Operational",
  PEER_UNREACHABLE: "Peer unreachable",
  CONNECTING: "Connecting",
  DOWN: "Down",
};

function classify(e: HistoryExecution): HistoryEntry {
  // Single source of truth = data-plane derived_state from the collector.
  const derived = e.derived_state ?? "DOWN";
  const healthy = derived === "OPERATIONAL";
  return {
    id: e.timestamp,
    timestamp: new Date(e.timestamp),
    healthy,
    derivedState: derived,
    ikeState: e.ike_state ?? "UNKNOWN",
    childSaState: e.child_state ?? "NONE",
    durationSeconds: e.duration_seconds ?? null,
    avgRttMs: e.avg_rtt_ms ?? null,
    problemCount: e.problems?.length ?? 0,
    problems: e.problems ?? [],
  };
}

function fmtDur(s: number | null): string {
  if (s == null) return "";
  const t = Math.round(s);
  if (t >= 3600) return `${Math.floor(t / 3600)}h ${Math.floor((t % 3600) / 60)}m`;
  if (t >= 60) return `${Math.floor(t / 60)}m ${t % 60}s`;
  return `${t}s`;
}

export function HistoryPanel() {
  const [viewMode, setViewMode] = useState<"timeline" | "graph">("timeline");
  const { data, isLoading, isError, error } = useHistory();

  const historyData: HistoryEntry[] = useMemo(
    () => (data?.executions ?? []).map(classify),
    [data]
  );

  // Newest-first timeline; chronological for graph
  const timeline = useMemo(() => [...historyData].reverse(), [historyData]);
  const chartData = useMemo(
    () =>
      historyData.map((entry) => ({
        time: entry.timestamp.toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
        }),
        status: entry.healthy ? 1 : 0,
      })),
    [historyData]
  );

  return (
    <div className="bg-[#252932] rounded-lg p-6 shadow-lg">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h2 className="text-xl font-semibold text-[#e8eaed]">
            24 Hour Reachability History
          </h2>
          {data && (
            <p className="text-xs text-[#9aa0a6] mt-1">
              {data.total_executions} state change
              {data.total_executions === 1 ? "" : "s"}
              {data.availability_24h?.uptime_pct != null
                ? ` • ${data.availability_24h.uptime_pct.toFixed(2)}% reachable`
                : ""}
            </p>
          )}
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setViewMode("timeline")}
            className={`px-4 py-2 rounded-lg transition-colors ${
              viewMode === "timeline"
                ? "bg-[#2196f3] text-white"
                : "bg-[#1a1d23] text-[#9aa0a6] hover:text-[#e8eaed]"
            }`}
          >
            Timeline
          </button>
          <button
            onClick={() => setViewMode("graph")}
            className={`px-4 py-2 rounded-lg transition-colors ${
              viewMode === "graph"
                ? "bg-[#2196f3] text-white"
                : "bg-[#1a1d23] text-[#9aa0a6] hover:text-[#e8eaed]"
            }`}
          >
            Graph
          </button>
        </div>
      </div>

      {isLoading && (
        <div className="flex items-center gap-2 text-[#9aa0a6] p-4">
          <Loader2 className="w-4 h-4 animate-spin" /> Loading history…
        </div>
      )}
      {isError && (
        <div className="flex items-center gap-2 p-4 bg-[#f44336]/10 border border-[#f44336]/30 rounded-lg text-[#f44336]">
          <AlertCircle className="w-5 h-5" />
          <span className="text-sm">Failed to load history: {(error as Error).message}</span>
        </div>
      )}
      {!isLoading && !isError && historyData.length === 0 && (
        <div className="text-[#9aa0a6] text-sm p-4">No executions recorded in the last 24 hours.</div>
      )}

      {!isLoading && !isError && historyData.length > 0 && viewMode === "timeline" && (
        <div className="h-96 overflow-y-auto pr-2">
          <div className="relative pl-8">
            <div className="absolute left-2 top-0 bottom-0 w-0.5 bg-[#1a1d23]" />

            {timeline.map((entry) => (
              <div
                key={entry.id}
                className="relative mb-4 group cursor-pointer hover:bg-[#1a1d23]/50 p-3 rounded-lg transition-colors"
              >
                <div
                  className={`absolute left-[-1.45rem] top-5 w-4 h-4 rounded-full border-2 ${
                    entry.healthy
                      ? "bg-[#4caf50] border-[#4caf50]"
                      : entry.derivedState === "PEER_UNREACHABLE" ||
                        entry.derivedState === "CONNECTING"
                      ? "bg-[#ff9800] border-[#ff9800]"
                      : "bg-[#f44336] border-[#f44336]"
                  }`}
                />

                <div className="flex items-start justify-between">
                  <div className="flex-1">
                    <div className="text-[#9aa0a6] text-sm mb-1">
                      {entry.timestamp.toLocaleString()}
                    </div>
                    <div className="flex items-center gap-2 mb-1">
                      {entry.healthy ? (
                        <CheckCircle2 className="w-4 h-4 text-[#4caf50]" />
                      ) : (
                        <XCircle className="w-4 h-4 text-[#f44336]" />
                      )}
                      <span className="text-[#e8eaed] text-sm">
                        {STATE_LABEL[entry.derivedState] ?? entry.derivedState}
                        {entry.durationSeconds != null
                          ? ` · ${fmtDur(entry.durationSeconds)}`
                          : ""}
                        {entry.avgRttMs != null ? ` · ${entry.avgRttMs} ms` : ""}
                      </span>
                    </div>
                    {entry.problemCount > 0 && (
                      <div className="flex items-center gap-2">
                        <AlertCircle className="w-4 h-4 text-[#f44336]" />
                        <span className="text-[#f44336] text-xs font-semibold">
                          {entry.problemCount} issue{entry.problemCount > 1 ? "s" : ""}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                <div className="hidden group-hover:block absolute left-0 top-full mt-2 bg-[#1a1d23] border border-[#252932] rounded-lg p-3 z-10 shadow-lg min-w-64">
                  <div className="text-xs space-y-1">
                    <div className="text-[#9aa0a6]">{entry.timestamp.toISOString()}</div>
                    <div className="text-[#e8eaed]">
                      State:{" "}
                      <span className={entry.healthy ? "text-[#4caf50]" : "text-[#f44336]"}>
                        {STATE_LABEL[entry.derivedState] ?? entry.derivedState}
                      </span>
                    </div>
                    <div className="text-[#e8eaed]">
                      Duration: {fmtDur(entry.durationSeconds) || "—"}
                    </div>
                    <div className="text-[#e8eaed]">
                      Avg probe RTT: {entry.avgRttMs != null ? `${entry.avgRttMs} ms` : "—"}
                    </div>
                    <div className="text-[#9aa0a6]">
                      IKE {entry.ikeState} · Child {entry.childSaState}
                    </div>
                    {entry.problems.length > 0 && (
                      <div className="text-[#f44336]">
                        Problems: {entry.problems.join("; ")}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {!isLoading && !isError && historyData.length > 0 && viewMode === "graph" && (
        <div className="h-96">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1a1d23" />
              <XAxis
                dataKey="time"
                stroke="#9aa0a6"
                tick={{ fill: "#9aa0a6", fontSize: 12 }}
                interval="preserveStartEnd"
              />
              <YAxis
                domain={[0, 1]}
                ticks={[0, 1]}
                tickFormatter={(value) => (value === 1 ? "UP" : "DOWN")}
                stroke="#9aa0a6"
                tick={{ fill: "#9aa0a6", fontSize: 12 }}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#1a1d23",
                  border: "1px solid #252932",
                  borderRadius: "8px",
                  color: "#e8eaed",
                }}
                labelStyle={{ color: "#9aa0a6" }}
                formatter={(value: number) =>
                  value === 1 ? ["UP", "Status"] : ["DOWN", "Status"]
                }
              />
              <Line
                type="stepAfter"
                dataKey="status"
                stroke="#4caf50"
                strokeWidth={2}
                dot={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
