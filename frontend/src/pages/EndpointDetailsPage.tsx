import { useQuery } from "@tanstack/react-query";
import { Activity, Cpu, FolderGit2, Network } from "lucide-react";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge, Card, CardContent, CardHeader, Select } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";
import { formatTimestamp } from "@/lib/utils";
import type { EndpointRow } from "@/pages/EndpointsPage";

interface HeartbeatRow {
  id: string;
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  logged_in_users: string[];
  agent_health: string;
  recorded_at: string;
}

interface EndpointDetail extends EndpointRow {
  latest_heartbeat: HeartbeatRow | null;
  active_credentials_count: number;
}

interface ProcessRow {
  id: string;
  pid: number;
  ppid: number | null;
  process_name: string;
  executable_path: string | null;
  username: string | null;
  file_sha256: string | null;
  cpu_percent: number;
  memory_percent: number;
  recorded_at: string;
}

interface NetworkRow {
  id: string;
  pid: number | null;
  process_name: string | null;
  protocol: string;
  local_address: string;
  local_port: number;
  remote_address: string | null;
  remote_port: number | null;
  connection_state: string;
  recorded_at: string;
}

interface FileRow {
  id: string;
  action: string;
  file_path: string;
  file_sha256: string | null;
  file_size_bytes: number | null;
  recorded_at: string;
}

export function EndpointDetailsPage() {
  const { endpointId } = useParams<{ endpointId?: string }>();
  const navigate = useNavigate();
  const [tab, setTab] = useState<"processes" | "network" | "files">("processes");

  const listQuery = useQuery({
    queryKey: ["endpoints-selector"],
    queryFn: () => apiFetch<EndpointRow[]>("/endpoints"),
  });

  const activeId = endpointId ?? listQuery.data?.[0]?.id;

  const detailQuery = useQuery({
    queryKey: ["endpoint-detail", activeId],
    queryFn: () => apiFetch<EndpointDetail>(`/endpoints/${activeId}`),
    enabled: Boolean(activeId),
  });

  const healthQuery = useQuery({
    queryKey: ["endpoint-health", activeId],
    queryFn: () => apiFetch<HeartbeatRow[]>(`/endpoints/${activeId}/health?limit=30`),
    enabled: Boolean(activeId),
  });

  const procQuery = useQuery({
    queryKey: ["endpoint-processes", activeId],
    queryFn: () => apiFetch<ProcessRow[]>(`/endpoints/${activeId}/processes?limit=100`),
    enabled: Boolean(activeId) && tab === "processes",
  });

  const netQuery = useQuery({
    queryKey: ["endpoint-network", activeId],
    queryFn: () => apiFetch<NetworkRow[]>(`/endpoints/${activeId}/network?limit=100`),
    enabled: Boolean(activeId) && tab === "network",
  });

  const fileQuery = useQuery({
    queryKey: ["endpoint-files", activeId],
    queryFn: () => apiFetch<FileRow[]>(`/endpoints/${activeId}/files?limit=100`),
    enabled: Boolean(activeId) && tab === "files",
  });

  if (!listQuery.isLoading && (listQuery.data ?? []).length === 0) {
    return (
      <Card>
        <CardHeader title="Endpoint Details" subtitle="No enrolled endpoints available" />
        <CardContent className="text-xs text-slate-400">
          Enroll a Windows or Linux endpoint agent to inspect live host telemetry.
        </CardContent>
      </Card>
    );
  }

  const ep = detailQuery.data;
  const chartData = [...(healthQuery.data ?? [])]
    .reverse()
    .map((h) => ({
      time: new Date(h.recorded_at).toLocaleTimeString(),
      cpu: h.cpu_percent,
      memory: h.memory_percent,
      disk: h.disk_percent,
    }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">
            {ep ? ep.hostname : "Endpoint Telemetry"}
          </h1>
          <p className="text-xs text-slate-400">
            {ep
              ? `${ep.os_name} ${ep.os_version} · ${ep.architecture} · Agent v${ep.agent_version}`
              : "Loading endpoint metadata..."}
          </p>
        </div>

        <div className="w-64">
          <Select
            value={activeId ?? ""}
            onChange={(e) => navigate(`/endpoints/${e.target.value}`)}
          >
            {(listQuery.data ?? []).map((item) => (
              <option key={item.id} value={item.id}>
                {item.hostname} ({item.status})
              </option>
            ))}
          </Select>
        </div>
      </div>

      {ep && (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Card>
            <CardContent>
              <div className="text-xs text-slate-400">Status &amp; Health</div>
              <div className="mt-2 flex items-center gap-2">
                <Badge tone={ep.status === "online" ? "ok" : "neutral"}>{ep.status}</Badge>
                <Badge tone={ep.latest_heartbeat?.agent_health === "healthy" ? "ok" : "medium"}>
                  {ep.latest_heartbeat?.agent_health ?? "unknown"}
                </Badge>
              </div>
              <div className="mt-2 text-xs text-slate-400">
                Heartbeat: {formatTimestamp(ep.last_heartbeat_at)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent>
              <div className="text-xs text-slate-400">CPU / Memory Utilization</div>
              <div className="mt-2 text-lg font-bold text-slate-100">
                {ep.latest_heartbeat
                  ? `${ep.latest_heartbeat.cpu_percent}% / ${ep.latest_heartbeat.memory_percent}%`
                  : "—"}
              </div>
              <div className="mt-1 text-xs text-slate-400">
                Disk: {ep.latest_heartbeat ? `${ep.latest_heartbeat.disk_percent}%` : "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent>
              <div className="text-xs text-slate-400">Logged-In Users</div>
              <div className="mt-2 text-sm font-medium text-slate-200">
                {ep.latest_heartbeat?.logged_in_users?.length
                  ? ep.latest_heartbeat.logged_in_users.join(", ")
                  : "None observed"}
              </div>
              <div className="mt-1 text-xs text-slate-400">IP: {ep.ip_address ?? "—"}</div>
            </CardContent>
          </Card>
          <Card>
            <CardContent>
              <div className="text-xs text-slate-400">Risk &amp; Credentials</div>
              <div className="mt-2 text-lg font-bold text-slate-100">{ep.risk_score}/100</div>
              <div className="mt-1 text-xs text-slate-400">
                Active credentials: {ep.active_credentials_count}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Telemetry Health Chart */}
      <Card>
        <CardHeader
          title="System Resource Telemetry"
          subtitle="CPU and Memory percentage across recent heartbeats"
          action={<Activity className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="h-64">
          {chartData.length === 0 ? (
            <div className="flex h-full items-center justify-center text-xs text-slate-400">
              No heartbeat history recorded yet.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0d1424",
                    borderColor: "#1e293b",
                    fontSize: "12px",
                  }}
                />
                <Area type="monotone" dataKey="cpu" stroke="#38bdf8" fill="#0284c7" fillOpacity={0.25} name="CPU %" />
                <Area type="monotone" dataKey="memory" stroke="#10b981" fill="#059669" fillOpacity={0.2} name="Memory %" />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </CardContent>
      </Card>

      {/* Telemetry Tabs */}
      <Card>
        <CardHeader
          title="Collected Endpoint Telemetry"
          subtitle="Process, network, and file activity persisted from agent batches"
          action={
            <div className="flex gap-1 rounded-lg bg-soc-bg p-1 text-xs">
              <button
                onClick={() => setTab("processes")}
                className={`flex items-center gap-1.5 rounded px-3 py-1.5 ${
                  tab === "processes" ? "bg-soc-panel text-sky-300" : "text-slate-400"
                }`}
              >
                <Cpu className="h-3.5 w-3.5" />
                Processes
              </button>
              <button
                onClick={() => setTab("network")}
                className={`flex items-center gap-1.5 rounded px-3 py-1.5 ${
                  tab === "network" ? "bg-soc-panel text-sky-300" : "text-slate-400"
                }`}
              >
                <Network className="h-3.5 w-3.5" />
                Network
              </button>
              <button
                onClick={() => setTab("files")}
                className={`flex items-center gap-1.5 rounded px-3 py-1.5 ${
                  tab === "files" ? "bg-soc-panel text-sky-300" : "text-slate-400"
                }`}
              >
                <FolderGit2 className="h-3.5 w-3.5" />
                Files
              </button>
            </div>
          }
        />
        <CardContent className="overflow-x-auto p-0">
          {tab === "processes" && (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">PID / PPID</th>
                  <th className="px-4 py-2.5">Process</th>
                  <th className="px-4 py-2.5">User</th>
                  <th className="px-4 py-2.5">Executable Path</th>
                  <th className="px-4 py-2.5">SHA-256</th>
                  <th className="px-4 py-2.5">Recorded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {(procQuery.data ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-5 text-center text-slate-400">
                      No process telemetry recorded yet.
                    </td>
                  </tr>
                ) : (
                  procQuery.data?.map((p) => (
                    <tr key={p.id}>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {p.pid} / {p.ppid ?? "—"}
                      </td>
                      <td className="px-4 py-2.5 font-medium text-slate-100">{p.process_name}</td>
                      <td className="px-4 py-2.5 text-slate-300">{p.username ?? "—"}</td>
                      <td className="px-4 py-2.5 max-w-xs truncate font-mono text-slate-400">
                        {p.executable_path ?? "—"}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">
                        {p.file_sha256 ? `${p.file_sha256.slice(0, 12)}...` : "—"}
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">{formatTimestamp(p.recorded_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {tab === "network" && (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Process (PID)</th>
                  <th className="px-4 py-2.5">Proto</th>
                  <th className="px-4 py-2.5">Local</th>
                  <th className="px-4 py-2.5">Remote</th>
                  <th className="px-4 py-2.5">State</th>
                  <th className="px-4 py-2.5">Recorded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {(netQuery.data ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-5 text-center text-slate-400">
                      No network telemetry recorded yet.
                    </td>
                  </tr>
                ) : (
                  netQuery.data?.map((n) => (
                    <tr key={n.id}>
                      <td className="px-4 py-2.5 text-slate-200">
                        {n.process_name ?? "unknown"} ({n.pid ?? "—"})
                      </td>
                      <td className="px-4 py-2.5 uppercase font-mono text-sky-300">{n.protocol}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {n.local_address}:{n.local_port}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {n.remote_address ? `${n.remote_address}:${n.remote_port}` : "—"}
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge tone="neutral">{n.connection_state}</Badge>
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">{formatTimestamp(n.recorded_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {tab === "files" && (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">File Path</th>
                  <th className="px-4 py-2.5">Size</th>
                  <th className="px-4 py-2.5">SHA-256</th>
                  <th className="px-4 py-2.5">Recorded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {(fileQuery.data ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-5 text-center text-slate-400">
                      No file integrity events recorded yet.
                    </td>
                  </tr>
                ) : (
                  fileQuery.data?.map((f) => (
                    <tr key={f.id}>
                      <td className="px-4 py-2.5">
                        <Badge tone={f.action === "deleted" ? "high" : "info"}>{f.action}</Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-200">{f.file_path}</td>
                      <td className="px-4 py-2.5 text-slate-400">
                        {f.file_size_bytes !== null ? `${f.file_size_bytes} B` : "—"}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">
                        {f.file_sha256 ? `${f.file_sha256.slice(0, 12)}...` : "—"}
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">{formatTimestamp(f.recorded_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
