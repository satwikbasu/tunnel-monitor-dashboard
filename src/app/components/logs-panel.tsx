import { useState, useRef, useEffect, useMemo } from "react";
import { Copy, RefreshCw, Check, Loader2, AlertCircle } from "lucide-react";
import { Switch } from "./ui/switch";
import { useLogsTimer, useLogsService, useLogsScript } from "../../lib/queries";

interface LogsPanelProps {
  activeTab: "timer" | "service" | "script";
}

function getLogColor(log: string) {
  if (log.includes("[ERROR]") || log.includes("ERROR ")) return "text-[#f44336]";
  if (log.includes("[WARNING]") || log.includes("WARNING")) return "text-[#ff9800]";
  if (log.includes("[INFO]")) return "text-[#2196f3]";
  if (log.includes("ESTABLISHED") || log.includes("INSTALLED")) return "text-[#4caf50]";
  if (log.includes("succeeded") || log.includes("SUCCESS")) return "text-[#4caf50]";
  return "text-[#cfd8dc]";
}

export function LogsPanel({ activeTab }: LogsPanelProps) {
  const [lineCount, setLineCount] = useState(25);
  const [autoScroll, setAutoScroll] = useState(true);
  const [copied, setCopied] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const timerQ = useLogsTimer(lineCount);
  const serviceQ = useLogsService(lineCount);
  const scriptQ = useLogsScript();

  const active =
    activeTab === "timer" ? timerQ : activeTab === "service" ? serviceQ : scriptQ;

  const logs: string[] = useMemo(() => {
    if (activeTab === "script") {
      const out = scriptQ.data?.output;
      return out ? out.split("\n").filter((l) => l.length > 0) : [];
    }
    const q = activeTab === "timer" ? timerQ : serviceQ;
    return (q.data?.logs ?? []).filter((l) => l.length > 0);
  }, [activeTab, timerQ.data, serviceQ.data, scriptQ.data]);

  useEffect(() => {
    if (autoScroll && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  const handleCopy = () => {
    navigator.clipboard.writeText(logs.join("\n"));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleRefresh = () => {
    active.refetch();
  };

  const isScript = activeTab === "script";

  return (
    <div className="bg-[#252932] rounded-lg p-6 shadow-lg">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-xl font-semibold text-[#e8eaed]">
          {activeTab === "timer"
            ? "Timer Logs"
            : activeTab === "service"
            ? "Service Logs"
            : "Last Script Execution"}
        </h2>
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <span className="text-sm text-[#9aa0a6]">Auto-scroll</span>
            <Switch checked={autoScroll} onCheckedChange={setAutoScroll} />
          </div>
          <select
            value={lineCount}
            onChange={(e) => setLineCount(Number(e.target.value))}
            disabled={isScript}
            title={isScript ? "Script log shows the latest full execution" : undefined}
            className="bg-[#1a1d23] text-[#e8eaed] px-3 py-2 rounded-lg border border-[#252932] outline-none focus:border-[#2196f3] disabled:opacity-50"
          >
            <option value={10}>Last 10 lines</option>
            <option value={25}>Last 25 lines</option>
            <option value={100}>Last 100 lines</option>
            <option value={500}>Last 500 lines</option>
          </select>
          <button
            onClick={handleCopy}
            disabled={logs.length === 0}
            className="p-2 hover:bg-[#1a1d23] rounded-lg transition-colors text-[#9aa0a6] hover:text-[#e8eaed] disabled:opacity-50"
            title="Copy to clipboard"
          >
            {copied ? (
              <Check className="w-5 h-5 text-[#4caf50]" />
            ) : (
              <Copy className="w-5 h-5" />
            )}
          </button>
          <button
            onClick={handleRefresh}
            className="p-2 hover:bg-[#1a1d23] rounded-lg transition-colors text-[#9aa0a6] hover:text-[#e8eaed]"
            title="Refresh logs"
          >
            <RefreshCw className={`w-5 h-5 ${active.isFetching ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      <div
        ref={scrollRef}
        className="bg-[#2d2d2d] rounded-lg p-4 h-96 overflow-y-auto font-mono text-xs"
      >
        {active.isLoading && (
          <div className="flex items-center gap-2 text-[#9aa0a6]">
            <Loader2 className="w-4 h-4 animate-spin" /> Loading…
          </div>
        )}
        {active.isError && (
          <div className="flex items-center gap-2 text-[#f44336]">
            <AlertCircle className="w-4 h-4" />
            Failed: {(active.error as Error).message}
          </div>
        )}
        {!active.isLoading && !active.isError && logs.length === 0 && (
          <div className="text-[#9aa0a6]">No log lines.</div>
        )}
        {logs.map((log, index) => (
          <div key={index} className={`${getLogColor(log)} mb-1 whitespace-pre-wrap break-all`}>
            {log}
          </div>
        ))}
      </div>
    </div>
  );
}
