// Thin fetch wrapper. All requests go to /api/* which Vite proxies to tunnel-api on 127.0.0.1:8000.

export class ApiError extends Error {
  status: number;
  body: string;
  constructor(message: string, status: number, body: string) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

async function request<T>(path: string, init?: RequestInit, timeoutMs = 15000): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`/api${path}`, { ...init, signal: controller.signal });
    const text = await res.text();
    if (!res.ok) {
      throw new ApiError(`HTTP ${res.status} on ${path}`, res.status, text);
    }
    return text ? (JSON.parse(text) as T) : (undefined as T);
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  healthcheck: () => request<import('./types').HealthcheckResponse>('/healthcheck'),
  status: () => request<import('./types').StatusResponse>('/status'),
  statusParsed: () => request<import('./types').StatusParsedResponse>('/status/parsed'),
  ping: () => request<import('./types').PingResponse>('/ping', undefined, 10000),
  logsTimer: (lines: number) =>
    request<import('./types').LogsLinesResponse>(`/logs/timer?lines=${lines}`),
  logsService: (lines: number) =>
    request<import('./types').LogsLinesResponse>(`/logs/service?lines=${lines}`),
  logsScript: () => request<import('./types').LogsScriptResponse>('/logs/script'),
  history: () => request<import('./types').HistoryResponse>('/history'),
  config: () => request<import('./types').ConfigResponse>('/config'),
  remediationConfig: () =>
    request<import('./types').RemediationConfigResponse>('/config/remediation'),
  remediateStart: () =>
    request<import('./types').RemediateStartResponse>('/remediate/start', { method: 'POST' }, 15000),
  remediateStatus: () =>
    request<import('./types').RemediateStatusResponse>('/remediate/status'),
};
