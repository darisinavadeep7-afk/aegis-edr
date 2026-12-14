import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Laptop, Search, ShieldOff, Terminal } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  Input,
  Select,
} from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";

export interface EndpointRow {
  id: string;
  organization_id: string;
  hostname: string;
  os_name: string;
  os_version: string;
  architecture: string;
  agent_version: string;
  ip_address: string | null;
  status: string;
  is_isolated: boolean;
  risk_score: number;
  last_heartbeat_at: string | null;
  created_at: string;
}

export function EndpointsPage() {
  const { hasPermission } = useAuth();
  const qc = useQueryClient();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [showEnrollHelp, setShowEnrollHelp] = useState(false);

  const endpointsQuery = useQuery({
    queryKey: ["endpoints", search, statusFilter],
    queryFn: () => {
      const params = new URLSearchParams();
      if (search.trim()) params.set("search", search.trim());
      if (statusFilter) params.set("status", statusFilter);
      const qs = params.toString();
      return apiFetch<EndpointRow[]>(`/endpoints${qs ? `?${qs}` : ""}`);
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/endpoints/${id}/revoke`, { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["endpoints"] }),
  });

  const statusTone = (status: string) => {
    if (status === "online") return "ok";
    if (status === "isolated") return "high";
    return "neutral";
  };

  const riskTone = (score: number) => {
    if (score >= 80) return "critical";
    if (score >= 60) return "high";
    if (score >= 40) return "medium";
    if (score >= 20) return "low";
    return "neutral";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Managed Endpoints</h1>
          <p className="text-xs text-slate-400">
            Enrolled Windows and Linux hosts reporting heartbeats and security telemetry.
          </p>
        </div>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => setShowEnrollHelp((prev) => !prev)}
        >
          <Terminal className="h-3.5 w-3.5" />
          {showEnrollHelp ? "Hide Enrollment CLI" : "Enroll New Endpoint"}
        </Button>
      </div>

      {showEnrollHelp && (
        <Card>
          <CardHeader
            title="Agent Enrollment Instructions"
            subtitle="Issue an Enrollment API Key in Settings, then run the agent CLI on Windows or Linux"
          />
          <CardContent className="space-y-2 text-xs text-slate-300">
            <pre className="overflow-x-auto rounded-lg border border-soc-border bg-soc-bg p-3 font-mono text-sky-300">
              {`python -m aegis_agent.cli enroll \\
  --server-url https://YOUR_AEGIS_HOST/api/v1 \\
  --enrollment-key YOUR_API_KEY
python -m aegis_agent.cli run`}
            </pre>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent className="flex flex-wrap gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <Input
              className="pl-9"
              placeholder="Search hostname or IP address..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Select
            className="w-48"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
            <option value="isolated">Isolated</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        <CardHeader
          title="Endpoint Inventory"
          subtitle={`${endpointsQuery.data?.length ?? 0} endpoint(s) matching filter`}
          action={<Laptop className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Hostname</th>
                <th className="px-4 py-3 font-medium">OS</th>
                <th className="px-4 py-3 font-medium">IP Address</th>
                <th className="px-4 py-3 font-medium">Agent</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Risk</th>
                <th className="px-4 py-3 font-medium">Last Heartbeat</th>
                <th className="px-4 py-3 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(endpointsQuery.data ?? []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center text-slate-400">
                    No enrolled endpoints yet. Use an enrollment API key to connect a Windows or
                    Linux agent.
                  </td>
                </tr>
              ) : (
                endpointsQuery.data?.map((ep) => (
                  <tr key={ep.id} className="hover:bg-soc-panel/30">
                    <td className="px-4 py-3 font-medium text-sky-300">
                      <Link to={`/endpoints/${ep.id}`} className="hover:underline">
                        {ep.hostname}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {ep.os_name} ({ep.architecture})
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {ep.ip_address ?? "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">v{ep.agent_version}</td>
                    <td className="px-4 py-3">
                      <Badge tone={statusTone(ep.status)}>{ep.status}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={riskTone(ep.risk_score)}>{ep.risk_score}/100</Badge>
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatTimestamp(ep.last_heartbeat_at)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Link
                          to={`/endpoints/${ep.id}`}
                          className="rounded border border-soc-border px-2 py-1 text-[11px] text-slate-200 hover:bg-soc-panel"
                        >
                          Inspect
                        </Link>
                        {hasPermission("endpoints:write") && ep.status !== "offline" && (
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => revokeMutation.mutate(ep.id)}
                            title="Revoke agent credentials"
                          >
                            <ShieldOff className="h-3 w-3" />
                          </Button>
                        )}
                      </div>
                    </td>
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
