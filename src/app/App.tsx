import { useState } from "react";
import { Toaster } from "./components/ui/sonner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./components/ui/tabs";
import { Header } from "./components/header";
import { Sidebar } from "./components/sidebar";
import { StatusPanel } from "./components/status-panel";
import { PingPanel } from "./components/ping-panel";
import { LogsPanel } from "./components/logs-panel";
import { HistoryPanel } from "./components/history-panel";
import { RemediationPanel } from "./components/remediation-panel";
import { ConfigPanel } from "./components/config-panel";
import { RefreshCw } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useRefresh } from "../context/RefreshContext";
import { useEventStream } from "../lib/useEventStream";

export default function App() {
  const [activeSection, setActiveSection] = useState("status");
  const { intervalMs, setIntervalMs } = useRefresh();
  const queryClient = useQueryClient();
  const streamState = useEventStream();

  const live = streamState === "open";
  const liveColor = live ? "#4caf50" : streamState === "error" ? "#f44336" : "#ff9800";
  const liveLabel = live ? "Live" : streamState === "error" ? "Reconnecting…" : "Connecting…";

  return (
    <div className="h-screen flex flex-col bg-[#1a1d23] text-[#e8eaed] font-['Inter']">
      <Header />

      <div className="flex-1 flex overflow-hidden">
        <Sidebar activeSection={activeSection} onSectionChange={setActiveSection} />

        <main className="flex-1 overflow-y-auto p-6">
          {/* Live-stream controls */}
          <div className="flex justify-end items-center gap-4 mb-6">
            <div className="flex items-center gap-2" title={`Stream: ${streamState}`}>
              <span
                className="w-2 h-2 rounded-full"
                style={{
                  backgroundColor: liveColor,
                  boxShadow: live ? `0 0 6px ${liveColor}` : undefined,
                }}
              />
              <span className="text-sm text-[#9aa0a6]">{liveLabel}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-sm text-[#9aa0a6]">Update every:</span>
              <select
                value={intervalMs}
                onChange={(e) => setIntervalMs(Number(e.target.value))}
                className="bg-[#252932] text-[#e8eaed] px-3 py-1.5 rounded-lg border border-[#1a1d23] outline-none focus:border-[#2196f3] text-sm"
              >
                <option value={10_000}>10s</option>
                <option value={30_000}>30s</option>
                <option value={60_000}>60s</option>
              </select>
            </div>
            <button
              onClick={() => queryClient.invalidateQueries()}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#252932] text-[#9aa0a6] hover:text-[#e8eaed] hover:bg-[#2d323c] transition-colors"
            >
              <RefreshCw className="w-4 h-4" />
              <span className="text-sm">Refresh now</span>
            </button>
          </div>

          {activeSection === "status" && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <StatusPanel />
                <PingPanel />
              </div>
            </div>
          )}

          {activeSection === "logs" && (
            <div className="space-y-6">
              <Tabs defaultValue="timer" className="w-full">
                <TabsList className="bg-[#252932] border border-[#1a1d23] mb-4">
                  <TabsTrigger
                    value="timer"
                    className="data-[state=active]:bg-[#2196f3] data-[state=active]:text-white text-[#ffffff]"
                  >
                    Timer Logs
                  </TabsTrigger>
                  <TabsTrigger
                    value="service"
                    className="data-[state=active]:bg-[#2196f3] data-[state=active]:text-white text-[#ffffff]"
                  >
                    Service Logs
                  </TabsTrigger>
                  <TabsTrigger
                    value="script"
                    className="data-[state=active]:bg-[#2196f3] data-[state=active]:text-white text-[#ffffff]"
                  >
                    Script Output
                  </TabsTrigger>
                </TabsList>
                <TabsContent value="timer">
                  <LogsPanel activeTab="timer" />
                </TabsContent>
                <TabsContent value="service">
                  <LogsPanel activeTab="service" />
                </TabsContent>
                <TabsContent value="script">
                  <LogsPanel activeTab="script" />
                </TabsContent>
              </Tabs>
            </div>
          )}

          {activeSection === "history" && (
            <div className="space-y-6">
              <HistoryPanel />
            </div>
          )}

          {activeSection === "actions" && (
            <div className="space-y-6">
              <div className="max-w-md">
                <RemediationPanel />
              </div>
            </div>
          )}

          {activeSection === "config" && (
            <div className="space-y-6">
              <ConfigPanel />
            </div>
          )}
        </main>
      </div>

      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: "#252932",
            color: "#e8eaed",
            border: "1px solid #1a1d23",
          },
        }}
      />
    </div>
  );
}
