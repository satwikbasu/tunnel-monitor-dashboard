import { useMutation, useQuery } from "@tanstack/react-query";
import { api } from "./api";

// status/parsed, history and healthcheck are kept live by the SSE stream
// (see useEventStream), which writes straight into the query cache. The queryFns
// below still serve the initial load and the manual "Refresh now" action.

export function useHealthcheck() {
  return useQuery({
    queryKey: ["healthcheck"],
    queryFn: api.healthcheck,
    retry: 1,
    staleTime: 5_000,
  });
}

export function useStatusParsed() {
  return useQuery({
    queryKey: ["status", "parsed"],
    queryFn: api.statusParsed,
    retry: 1,
  });
}

export function useHistory() {
  return useQuery({
    queryKey: ["history"],
    queryFn: api.history,
    retry: 1,
  });
}

export function useLogsTimer(lines: number) {
  return useQuery({
    queryKey: ["logs", "timer", lines],
    queryFn: () => api.logsTimer(lines),
  });
}

export function useLogsService(lines: number) {
  return useQuery({
    queryKey: ["logs", "service", lines],
    queryFn: () => api.logsService(lines),
  });
}

export function useLogsScript() {
  return useQuery({
    queryKey: ["logs", "script"],
    queryFn: api.logsScript,
  });
}

export function useConfig() {
  return useQuery({
    queryKey: ["config"],
    queryFn: api.config,
    staleTime: 5 * 60_000, // config rarely changes
  });
}

export function useRemediationConfig() {
  return useQuery({
    queryKey: ["config", "remediation"],
    queryFn: api.remediationConfig,
    staleTime: 5 * 60_000,
  });
}

export function usePingMutation() {
  return useMutation({ mutationFn: api.ping });
}

export function useStartRemediationMutation() {
  return useMutation({ mutationFn: api.remediateStart });
}
