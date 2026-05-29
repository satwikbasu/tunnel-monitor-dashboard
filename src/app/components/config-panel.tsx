import { useState } from "react";
import { Copy, Check, AlertCircle, Loader2, RefreshCw, Clock } from "lucide-react";
import { useConfig, useRemediationConfig } from "../../lib/queries";

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      onClick={() => {
        navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }}
      className="p-2 hover:bg-[#1a1d23] rounded-lg transition-colors text-[#9aa0a6] hover:text-[#e8eaed]"
      title="Copy to clipboard"
    >
      {copied ? <Check className="w-4 h-4 text-[#4caf50]" /> : <Copy className="w-4 h-4" />}
    </button>
  );
}

function RemediationStepsCard() {
  const { data, isLoading, isError, error } = useRemediationConfig();

  return (
    <div className="bg-[#252932] rounded-lg p-6 shadow-lg">
      <h2 className="text-xl font-semibold text-[#e8eaed] mb-1">Automated Recovery Steps</h2>
      <p className="text-xs text-[#9aa0a6] mb-4">
        Ordered actions the monitor runs when the tunnel is detected down. Each step is
        verified before moving to the next.
      </p>

      {isLoading && (
        <div className="flex items-center gap-2 text-[#9aa0a6]">
          <Loader2 className="w-4 h-4 animate-spin" /> Loading…
        </div>
      )}
      {isError && (
        <div className="flex items-center gap-2 p-4 bg-[#f44336]/10 border border-[#f44336]/30 rounded-lg text-[#f44336]">
          <AlertCircle className="w-5 h-5" />
          <span className="text-sm">Failed to load recovery steps: {(error as Error).message}</span>
        </div>
      )}

      {data && (
        <div className="space-y-3">
          {data.actions.map((a) => (
            <div key={a.step} className="bg-[#1a1d23] rounded-lg p-4">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-3">
                  <span className="flex items-center justify-center w-6 h-6 rounded-full bg-[#2196f3]/20 text-[#2196f3] text-xs font-semibold">
                    {a.step}
                  </span>
                  <span className="text-[#e8eaed] font-medium">{a.name}</span>
                </div>
                {a.wait_after != null && (
                  <span className="flex items-center gap-1 text-xs text-[#9aa0a6]">
                    <Clock className="w-3 h-3" />
                    wait {a.wait_after}s
                  </span>
                )}
              </div>
              <pre className="bg-[#2d2d2d] rounded-md p-3 overflow-x-auto text-xs font-mono text-[#cfd8dc] whitespace-pre-wrap break-all">
                {a.command}
              </pre>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function ConfigPanel() {
  const { data, isLoading, isError, error, refetch, isFetching } = useConfig();

  return (
    <div className="space-y-6">
      <div className="bg-[#252932] rounded-lg p-6 shadow-lg">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-xl font-semibold text-[#e8eaed]">IPsec Configuration</h2>
          <button
            onClick={() => refetch()}
            className="p-2 hover:bg-[#1a1d23] rounded-lg transition-colors text-[#9aa0a6] hover:text-[#e8eaed]"
            title="Reload"
          >
            <RefreshCw className={`w-5 h-5 ${isFetching ? "animate-spin" : ""}`} />
          </button>
        </div>

        {isLoading && (
          <div className="flex items-center gap-2 text-[#9aa0a6]">
            <Loader2 className="w-4 h-4 animate-spin" /> Loading…
          </div>
        )}
        {isError && (
          <div className="flex items-center gap-2 p-4 bg-[#f44336]/10 border border-[#f44336]/30 rounded-lg text-[#f44336]">
            <AlertCircle className="w-5 h-5" />
            <span className="text-sm">Failed to load config: {(error as Error).message}</span>
          </div>
        )}

        {data && (
          <div className="space-y-6">
            <section>
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold text-[#9aa0a6]">/etc/ipsec.conf</h3>
                {data.ipsec_conf && <CopyButton text={data.ipsec_conf} />}
              </div>
              <pre className="bg-[#2d2d2d] rounded-lg p-4 overflow-x-auto text-xs font-mono text-[#cfd8dc] whitespace-pre">
                {data.ipsec_conf ?? data.ipsec_conf_error ?? "—"}
              </pre>
            </section>

            <section>
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold text-[#9aa0a6]">
                  /etc/ipsec.secrets <span className="text-[#9aa0a6]">(PSK redacted)</span>
                </h3>
                {data.ipsec_secrets && <CopyButton text={data.ipsec_secrets} />}
              </div>
              <pre className="bg-[#2d2d2d] rounded-lg p-4 overflow-x-auto text-xs font-mono text-[#cfd8dc] whitespace-pre">
                {data.ipsec_secrets ?? data.ipsec_secrets_error ?? "—"}
              </pre>
            </section>
          </div>
        )}
      </div>

      <RemediationStepsCard />
    </div>
  );
}
