// Mirrors tunnel-api.py response shapes.

export interface HealthcheckResponse {
  status: string;
  api_version: string;
  timestamp: string;
}

export interface StatusResponse {
  success: boolean;
  output: string;
  error: string | null;
  timestamp: string;
}

// Authoritative tunnel state from the data-plane probe (collector). Header,
// Status panel and timeline all render from this so they cannot disagree.
export type DerivedState =
  | "OPERATIONAL"
  | "PEER_UNREACHABLE"
  | "CONNECTING"
  | "DOWN";

export interface Availability {
  window_hours: number;
  uptime_seconds: number;
  downtime_seconds: number;
  measured_seconds: number;
  uptime_pct: number | null;
  sample_count: number;
}

export interface StatusParsedResponse {
  success: boolean;
  connection_name: string | null;
  local_ip: string | null;
  peer_ip: string | null;
  ike_state: string | null;
  child_state: string | null;
  sa_up: number;
  sa_connecting: number;
  established_at: string | null;
  uptime_seconds: number | null;
  bytes_in: number | null;
  bytes_out: number | null;
  raw: string;
  timestamp: string;
  error?: string;
  // Added by the v2 (FastAPI) backend, sourced from the liveness collector.
  derived_state: DerivedState | null;
  reachable: boolean | null;
  rtt_ms: number | null;
  collector_ts?: string | null;
  collector_available?: boolean;
  availability_24h?: Availability;
}

export interface PingResponse {
  success: boolean;
  reachable: boolean;
  target: string;
  response_time_ms: number | null;
  method: string;
  timestamp: string;
}

export interface LogsLinesResponse {
  success: boolean;
  logs: string[];
  error: string | null;
}

export interface LogsScriptResponse {
  success: boolean;
  output: string;
  line_count: number;
}

export interface HistoryTraffic {
  bytes_in: number;
  bytes_out: number;
  delta_in?: number;
  delta_out?: number;
}

export interface HistoryExecution {
  timestamp: string;
  ike_state?: string;
  child_state?: string;
  traffic: HistoryTraffic | null;
  problems: string[];
  // v2 collector-sourced segment fields
  derived_state?: DerivedState;
  reachable?: boolean;
  duration_seconds?: number;
  avg_rtt_ms?: number | null;
  sample_count?: number;
}

export interface HistoryResponse {
  success: boolean;
  total_executions: number;
  time_range: string;
  source?: string;
  availability_24h?: Availability;
  executions: HistoryExecution[];
}

export interface ConfigResponse {
  ipsec_conf?: string;
  ipsec_conf_error?: string;
  ipsec_secrets?: string;
  ipsec_secrets_error?: string;
}

export interface RemediationAction {
  step: number;
  name: string;
  command: string;
  wait_after: number | null;
}

export interface RemediationConfigResponse {
  success: boolean;
  total_steps: number;
  actions: RemediationAction[];
  error?: string;
}

export interface RemediateStartResponse {
  success: boolean;
  already_running: boolean;
  track_exec_id: string | null;
  prev_exec_id: string | null;
  started_at: string;
  error?: string;
}

export interface RemediateStatusResponse {
  success: boolean;
  exec_id: string | null;
  running: boolean;
  output: string | null;
  timestamp: string;
}
