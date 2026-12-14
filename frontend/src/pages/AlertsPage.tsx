import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, CardContent, CardHeader, Select } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";

interface AlertRow {
  id: string;
  endpoint_id: string;
  detection_id: string | null;
  title: string;
  severity: string;
  risk_score: number;
  status: string;
  created_at: string;
}

const ALERT_STATUSES = ["open", "acknowledged", "investigating", "resolved", "false_positive"];

export function AlertsPage() {
  const { hasPermission } = useAuth();
  const qc = useQueryClient();

  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");

  const alertsQuery = useQuery({
    queryKey: ["alerts", statusFilter, severityFilter],
    queryFn: () => {
      const params = new URLSearchParams();
      if (statusFilter) params.set("status", statusFilter);
      if (severityFilter) params.set("severity", severityFilter);
      const qs = params.toString();
      return apiFetch<AlertRow[]>(`/alerts${qs ? `?${qs}` : ""}`);
    },
  });

  const triageMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiFetch(`/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["alerts"] }),
  });

  const canWrite = hasPermission("alerts:write");

  const sevTone = (s: string) => {
    if (s === "critical") return "critical";
    if (s === "high") return "high";
    if (s === "medium") return "medium";
    if (s === "low") return "low";
    return "neutral";
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Security Alerts Queue</h1>
        <p className="text-xs text-slate-400">
          Risk-scored alerts generated from hybrid rule and AI anomaly detections.
        </p>
      </div>

      <Card>
        <CardContent className="flex flex-wrap gap-3">
          <Select
            className="w-48"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            {ALERT_STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </Select>
          <Select
            className="w-48"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        <CardHeader
          title="Active & Historical Alerts"
          subtitle={`${alertsQuery.data?.length ?? 0} alert(s)`}
          action={<AlertTriangle className="h-4 w-4 text-orange-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Severity / Risk</th>
                <th className="px-4 py-3">Alert Title</th>
                <th className="px-4 py-3">Endpoint</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(alertsQuery.data ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                    No alerts matching current filter.
                  </td>
                </tr>
              ) : (
                alertsQuery.data?.map((a) => (
                  <tr key={a.id} className="hover:bg-soc-panel/30">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Badge tone={sevTone(a.severity)}>{a.severity}</Badge>
                        <span className="font-mono font-bold text-slate-100">{a.risk_score}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-medium text-slate-200">{a.title}</td>
                    <td className="px-4 py-3 font-mono">
                      <Link to={`/endpoints/${a.endpoint_id}`} className="text-sky-300 hover:underline">
                        {a.endpoint_id.slice(0, 8)}...
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      {canWrite ? (
                        <Select
                          className="w-40 py-1 text-xs"
                          value={a.status}
                          onChange={(e) =>
                            triageMutation.mutate({ id: a.id, status: e.target.value })
                          }
                        >
                          {ALERT_STATUSES.map((st) => (
                            <option key={st} value={st}>
                              {st}
                            </option>
                          ))}
                        </Select>
                      ) : (
                        <Badge tone="neutral">{a.status}</Badge>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-400">{formatTimestamp(a.created_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
