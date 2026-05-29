import { CheckCircle2, XCircle, Loader2 } from "lucide-react";
import { formatDistanceToNow } from "date-fns";
import { usePingMutation } from "../../lib/queries";

export function PingPanel() {
  const ping = usePingMutation();
  const result = ping.data;
  const testing = ping.isPending;
  const testedAt = ping.isSuccess ? new Date(result!.timestamp) : null;

  return (
    <div className="bg-[#252932] rounded-lg p-6 shadow-lg hover:shadow-xl transition-shadow">
      <h2 className="text-xl font-semibold text-[#e8eaed] mb-4">Connectivity Test</h2>

      <button
        onClick={() => ping.mutate()}
        disabled={testing}
        className="w-full bg-[#2196f3] hover:bg-[#1976d2] disabled:bg-[#2196f3]/50 text-white py-3 px-6 rounded-lg font-semibold transition-colors flex items-center justify-center gap-2 mb-6"
      >
        {testing && <Loader2 className="w-5 h-5 animate-spin" />}
        {testing ? "Testing..." : "Test Ping"}
      </button>

      {ping.isError && (
        <div className="p-4 bg-[#f44336]/10 border border-[#f44336]/30 rounded-lg text-[#f44336] text-sm mb-4">
          Request failed: {(ping.error as Error).message}
        </div>
      )}

      {result && (
        <div className="space-y-4">
          <div
            className={`flex items-center gap-3 p-4 rounded-lg ${
              result.reachable
                ? "bg-[#4caf50]/10 border border-[#4caf50]/30"
                : "bg-[#f44336]/10 border border-[#f44336]/30"
            }`}
          >
            {result.reachable ? (
              <CheckCircle2 className="w-6 h-6 text-[#4caf50]" />
            ) : (
              <XCircle className="w-6 h-6 text-[#f44336]" />
            )}
            <span
              className={`text-lg font-semibold ${
                result.reachable ? "text-[#4caf50]" : "text-[#f44336]"
              }`}
            >
              {result.reachable ? "Reachable" : "Unreachable"}
            </span>
          </div>

          <div className="space-y-3">
            <div className="flex justify-between items-center text-sm">
              <span className="text-[#9aa0a6]">Target:</span>
              <span className="text-[#e8eaed] font-mono">{result.target}</span>
            </div>
            <div className="flex justify-between items-center text-sm">
              <span className="text-[#9aa0a6]">Method:</span>
              <span className="text-[#e8eaed]">{result.method}</span>
            </div>
            <div className="flex justify-between items-center text-sm">
              <span className="text-[#9aa0a6]">Response Time:</span>
              <span className="text-[#e8eaed] font-semibold">
                {result.response_time_ms != null
                  ? `${result.response_time_ms.toFixed(1)} ms`
                  : "—"}
              </span>
            </div>
            {testedAt && (
              <div className="flex justify-between items-center text-xs">
                <span className="text-[#9aa0a6]">Last tested:</span>
                <span className="text-[#9aa0a6]">
                  {formatDistanceToNow(testedAt, { addSuffix: true })}
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {!result && !testing && !ping.isError && (
        <div className="text-center text-[#9aa0a6] text-sm py-8">
          Click the button above to test connectivity
        </div>
      )}
    </div>
  );
}
