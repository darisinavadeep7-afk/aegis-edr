import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert } from "lucide-react";
import { FormEvent, useState } from "react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  Input,
  Select,
} from "@/components/ui/primitives";
import { ApiError, apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";
import type { EndpointRow } from "@/pages/EndpointsPage";

interface ResponseActionRow {
  id: string;
  endpoint_id: string;
  action_type: string;
  parameters: Record<string, unknown>;
  status: string;
  result_output: string | null;
  created_at: string;
}

export function ResponseCenterPage() {
  const { hasPermission } = useAuth();
  const qc = useQueryClient();

  const [endpointId, setEndpointId] = useState("");
  const [actionType, setActionType] = useState("collect_forensic_telemetry");
  const [paramJson, setParamJson] = useState("{}");
  const [error, setError] = useState<string | null>(null);

  const endpointsQuery = useQuery({
    queryKey: ["endpoints-for-response"],
    queryFn: () => apiFetch<EndpointRow[]>("/endpoints"),
  });

  const actionsQuery = useQuery({
    queryKey: ["response-actions"],
    queryFn: () => apiFetch<ResponseActionRow[]>("/response/actions"),
  });

  const requestMutation = useMutation({
    mutationFn: () =>
      apiFetch("/response/actions", {
        method: "POST",
        body: JSON.stringify({
          endpoint_id: endpointId || endpointsQuery.data?.[0]?.id,
          action_type: actionType,
          parameters: JSON.parse(paramJson || "{}"),
        }),
      }),
    onSuccess: () => {
      setError(null);
      void qc.invalidateQueries({ queryKey: ["response-actions"] });
    },
    onError: (err) => {
      setError(err instanceof ApiError ? err.message : "Failed to queue response action");
    },
  });

  const approveMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/response/actions/${id}/approve`, { method: "POST" }),
    onSuccess: () => {
      setError(null);
      void qc.invalidateQueries({ queryKey: ["response-actions"] });
    },
    onError: (err) => {
      setError(err instanceof ApiError ? err.message : "Approval blocked");
    },
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/response/actions/${id}/cancel`, { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["response-actions"] }),
  });

  const canRequest = hasPermission("response:request");
  const canApprove = hasPermission("response:approve");

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Response &amp; Containment Center</h1>
        <p className="text-xs text-slate-400">
          Allowlisted containment actions governed by organization policy (monitor_only by default;
          switch to approval_required or policy_authorized in Organizations to execute).
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/50 px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      {canRequest && (
        <Card>
          <CardHeader
            title="Request Containment Action"
            action={<ShieldAlert className="h-4 w-4 text-amber-400" />}
          />
          <CardContent>
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                requestMutation.mutate();
              }}
              className="grid gap-3 md:grid-cols-4"
            >
              <Select
                value={endpointId || endpointsQuery.data?.[0]?.id || ""}
                onChange={(e) => setEndpointId(e.target.value)}
              >
                {(endpointsQuery.data ?? []).map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {ep.hostname}
                  </option>
                ))}
              </Select>
              <Select value={actionType} onChange={(e) => setActionType(e.target.value)}>
                <option value="collect_forensic_telemetry">Collect Forensic Telemetry</option>
                <option value="terminate_process">Terminate Process</option>
                <option value="quarantine_file">Quarantine File</option>
                <option value="isolate_endpoint">Isolate Endpoint</option>
                <option value="unisolate_endpoint">Lift Isolation (Rollback)</option>
                <option value="block_network_destination">Block Network Destination</option>
                <option value="disable_agent_credential">Disable Agent Credential</option>
              </Select>
              <Input
                className="font-mono text-xs"
                placeholder='{"pid": 1234}'
                value={paramJson}
                onChange={(e) => setParamJson(e.target.value)}
              />
              <Button type="submit" disabled={(endpointsQuery.data ?? []).length === 0}>
                Submit Action
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader title="Response Action Audit Queue" />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Parameters</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Output</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-4 py-3">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(actionsQuery.data ?? []).map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3 font-mono font-semibold text-sky-300">
                    {a.action_type}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {JSON.stringify(a.parameters)}
                  </td>
                  <td className="px-4 py-3">
                    <Badge
                      tone={
                        a.status === "completed"
                          ? "ok"
                          : a.status === "failed"
                          ? "critical"
                          : "medium"
                      }
                    >
                      {a.status}
                    </Badge>
                  </td>
                  <td className="px-4 py-3 max-w-xs truncate text-slate-300">
                    {a.result_output ?? "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-400">{formatTimestamp(a.created_at)}</td>
                  <td className="px-4 py-3 flex gap-2">
                    {canApprove && a.status === "pending_approval" && (
                      <Button size="sm" onClick={() => approveMutation.mutate(a.id)}>
                        Approve
                      </Button>
                    )}
                    {(a.status === "pending_approval" || a.status === "approved") && (
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => cancelMutation.mutate(a.id)}
                      >
                        Cancel
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
