import { useState, useEffect, useRef } from "react";
import { AlertTriangle, Loader2, CheckCircle2, XCircle, X } from "lucide-react";
import { toast } from "sonner";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { useStartRemediationMutation } from "../../lib/queries";

function colorize(line: string) {
  if (line.includes("[ERROR]") || line.includes("ERROR ")) return "text-[#f44336]";
  if (line.includes("[WARNING]") || line.includes("WARNING")) return "text-[#ff9800]";
  if (line.includes("[INFO]")) return "text-[#2196f3]";
  if (line.includes("succeeded") || line.includes("SUCCESS")) return "text-[#4caf50]";
  return "text-[#cfd8dc]";
}

export function RemediationPanel() {
  const [showModal, setShowModal] = useState(false);
  const [prevExecId, setPrevExecId] = useState<string | null>(null);
  const [targetExecId, setTargetExecId] = useState<string | null>(null);
  const [polling, setPolling] = useState(false);
  const notified = useRef(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const start = useStartRemediationMutation();

  const status = useQuery({
    queryKey: ["remediate", "status"],
    queryFn: api.remediateStatus,
    enabled: polling,
    refetchInterval: polling ? 2000 : false,
  });

  const d = status.data;

  // Lock onto the run we're tracking: either the in-progress one the backend handed us,
  // or the first new execution block that appears after we launched.
  useEffect(() => {
    if (!polling || targetExecId != null || !d?.exec_id) return;
    if (d.exec_id !== prevExecId) setTargetExecId(d.exec_id);
  }, [polling, targetExecId, d?.exec_id, prevExecId]);

  const isOurs = targetExecId != null && d?.exec_id === targetExecId;
  const finished = isOurs && d!.running === false;
  const output = isOurs ? d!.output ?? "" : "";
  const outputLines = output ? output.split("\n").filter((l) => l.length > 0) : [];
  const succeeded =
    finished && !output.includes("All remediation steps completed but tunnel is still down");

  // Stop polling + notify once our run completes.
  useEffect(() => {
    if (!polling || !finished || notified.current) return;
    notified.current = true;
    setPolling(false);
    if (succeeded) toast.success("Remediation completed — tunnel healthy");
    else toast.error("Remediation finished — tunnel still down");
  }, [polling, finished, succeeded]);

  // Auto-scroll output to bottom as it streams.
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [outputLines.length]);

  const onStart = async () => {
    setShowModal(true);
    notified.current = false;
    setPolling(false);
    setTargetExecId(null);
    try {
      const r = await start.mutateAsync();
      setPrevExecId(r.prev_exec_id);
      setTargetExecId(r.track_exec_id);
      setPolling(true);
    } catch (err) {
      toast.error(`Could not start remediation: ${(err as Error).message}`);
    }
  };

  const closeModal = () => {
    setShowModal(false);
    setPolling(false);
    notified.current = false;
    setTargetExecId(null);
    start.reset();
  };

  const inProgress = showModal && !finished && !start.isError;
  const waitingForStart = inProgress && !isOurs;

  return (
    <>
      <div className="bg-[#252932] rounded-lg p-6 shadow-lg hover:shadow-xl transition-shadow">
        <h2 className="text-xl font-semibold text-[#e8eaed] mb-4">Manual Actions</h2>

        <button
          onClick={onStart}
          disabled={inProgress}
          className="w-full bg-[#f44336] hover:bg-[#d32f2f] disabled:bg-[#f44336]/50 text-white py-3 px-6 rounded-lg font-semibold transition-colors flex items-center justify-center gap-2"
        >
          <AlertTriangle className="w-5 h-5" />
          Force Remediation
        </button>

        <div className="mt-4 p-4 bg-[#ff9800]/10 border border-[#ff9800]/30 rounded-lg">
          <p className="text-[#ff9800] text-sm">
            This runs the automated recovery steps (reload → restart → purge → emergency
            restart). Output streams live below as each step executes.
          </p>
        </div>
      </div>

      {showModal && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 p-8">
          <div className="bg-[#252932] rounded-lg shadow-2xl w-full max-w-3xl max-h-[80vh] flex flex-col">
            <div className="flex items-center justify-between p-6 border-b border-[#1a1d23]">
              <h3 className="text-xl font-semibold text-[#e8eaed] flex items-center gap-2">
                {inProgress && <Loader2 className="w-5 h-5 animate-spin text-[#2196f3]" />}
                {finished && succeeded && <CheckCircle2 className="w-5 h-5 text-[#4caf50]" />}
                {finished && !succeeded && <XCircle className="w-5 h-5 text-[#f44336]" />}
                {start.isError
                  ? "Failed to Start"
                  : waitingForStart
                  ? "Starting Remediation…"
                  : inProgress
                  ? "Running Remediation…"
                  : succeeded
                  ? "Remediation Complete"
                  : "Remediation Finished"}
              </h3>
              {!inProgress && (
                <button
                  onClick={closeModal}
                  className="text-[#9aa0a6] hover:text-[#e8eaed] transition-colors"
                >
                  <X className="w-6 h-6" />
                </button>
              )}
            </div>

            {inProgress && (
              <div className="px-6 pt-4">
                <div className="w-full bg-[#1a1d23] rounded-full h-2 overflow-hidden">
                  <div className="bg-[#2196f3] h-full animate-pulse" style={{ width: "100%" }} />
                </div>
                <p className="text-xs text-[#9aa0a6] mt-2">
                  Streaming live output (polling every 2s). This typically takes 60–120 seconds.
                </p>
              </div>
            )}

            <div className="flex-1 overflow-y-auto p-6">
              <div
                ref={scrollRef}
                className="bg-[#2d2d2d] rounded-lg p-4 font-mono text-xs min-h-[200px] max-h-[50vh] overflow-y-auto"
              >
                {start.isError && (
                  <div className="text-[#f44336]">
                    Could not start: {(start.error as Error).message}
                  </div>
                )}
                {waitingForStart && (
                  <div className="text-[#2196f3] flex items-center gap-2">
                    <Loader2 className="w-4 h-4 animate-spin" />
                    Launching remediation run…
                  </div>
                )}
                {outputLines.map((line, i) => (
                  <div key={i} className={`mb-1 whitespace-pre-wrap break-all ${colorize(line)}`}>
                    {line}
                  </div>
                ))}
              </div>
            </div>

            <div className="p-6 border-t border-[#1a1d23] flex justify-end gap-3">
              {!inProgress && (
                <button
                  onClick={closeModal}
                  className="px-6 py-2 bg-[#2196f3] hover:bg-[#1976d2] text-white rounded-lg transition-colors"
                >
                  Close
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
