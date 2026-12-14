import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, Flame, Laptop, Radar, Users } from "lucide-react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge, Card, CardContent, CardHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";
import { formatTimestamp } from "@/lib/utils";

interface DashboardSummary {
  organization: {
    id: string;
    name: string;
    slug: string;
    response_policy_mode: string;
  };
  metrics: {
    total_endpoints: number;
    online_endpoints: number;
    offline_endpoints: number;
    critical_alerts: number;
    high_alerts: number;
    open_incidents: number;
    total_detections: number;
    total_users: number;
    total_organizations: number;
  };
  severity_distribution: Array<{ severity: string; count: number }>;
  top_categories: Array<{ category: string; count: number }>;
  recent_detections: Array<{
    id: string;
    endpoint_id: string;
    category: string;
    severity: string;
    risk_score: number;
    confidence: number;
    explanation: string;
    last_seen_at: string;
  }>;
  recent_audit_events: Array<{
    id: string;
    action: string;
    actor_email: string | null;
    outcome: string;
    created_at: string;
  }>;
}

interface HealthReady {
  status: string;
  service: string;
  version: string;
  database: string;
  environment: string;
}

export function OverviewPage() {
  const summaryQuery = useQuery({
    queryKey: ["dashboard-summary"],
    queryFn: () => apiFetch<DashboardSummary>("/dashboard/summary"),
  });

  const healthQuery = useQuery({
    queryKey: ["health-ready"],
    queryFn: () => apiFetch<HealthReady>("/health/ready"),
  });

  const metrics = summaryQuery.data?.metrics;

  const statCards = [
    {
      label: "Registered Endpoints",
      value: metrics?.total_endpoints ?? 0,
      sub: `${metrics?.online_endpoints ?? 0} online / ${metrics?.offline_endpoints ?? 0} offline`,
      icon: Laptop,
    },
    {
      label: "Critical Alerts",
      value: metrics?.critical_alerts ?? 0,
      sub: `${metrics?.high_alerts ?? 0} high severity open`,
      icon: AlertTriangle,
    },
    {
      label: "Open Incidents",
      value: metrics?.open_incidents ?? 0,
      sub: `${metrics?.total_detections ?? 0} total detections`,
      icon: Flame,
    },
    {
      label: "Tenant Users",
      value: metrics?.total_users ?? 0,
      sub: `${metrics?.total_organizations ?? 1} visible tenant(s)`,
      icon: Users,
    },
  ];

  const sevTone = (s: string) => {
    if (s === "critical") return "critical";
    if (s === "high") return "high";
    if (s === "medium") return "medium";
    if (s === "low") return "low";
    return "neutral";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Security Operations Overview</h1>
          <p className="text-xs text-slate-400">
            Live telemetry, hybrid threat detections, and platform control plane status for{" "}
            {summaryQuery.data?.organization.name ?? "current tenant"}.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone={healthQuery.data?.status === "ready" ? "ok" : "medium"}>
            API: {healthQuery.data?.status ?? "checking"}
          </Badge>
          <Badge tone="info">
            Policy: {summaryQuery.data?.organization.response_policy_mode ?? "monitor_only"}
          </Badge>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <Card key={card.label}>
              <CardContent className="flex items-start justify-between">
                <div>
                  <div className="text-xs font-medium text-slate-400">{card.label}</div>
                  <div className="mt-2 text-2xl font-bold text-slate-100">
                    {summaryQuery.isLoading ? "—" : card.value}
                  </div>
                  <div className="mt-1 text-xs text-slate-400">{card.sub}</div>
                </div>
                <div className="rounded-lg border border-soc-border bg-soc-panel p-2.5 text-sky-400">
                  <Icon className="h-5 w-5" />
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Threat Severity Distribution */}
        <Card>
          <CardHeader
            title="Threat Severity Distribution"
            subtitle="Live counts across DetectionResult severity bands"
            action={<Radar className="h-4 w-4 text-sky-400" />}
          />
          <CardContent className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summaryQuery.data?.severity_distribution ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="severity" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0d1424",
                    borderColor: "#1e293b",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        {/* Recent Detections */}
        <Card>
          <CardHeader
            title="Recent Threat Detections"
            subtitle="Explainable rule + AI behavioral alerts"
            action={
              <Link to="/detections" className="text-xs text-sky-300 hover:underline">
                View All
              </Link>
            }
          />
          <CardContent className="p-0">
            <div className="divide-y divide-soc-border">
              {(summaryQuery.data?.recent_detections ?? []).length === 0 ? (
                <div className="p-5 text-xs text-slate-400">No threat detections recorded yet.</div>
              ) : (
                summaryQuery.data?.recent_detections.map((d) => (
                  <div key={d.id} className="flex items-center justify-between gap-3 px-5 py-3 text-xs">
                    <div className="min-w-0">
                      <div className="truncate font-medium text-slate-200">{d.explanation}</div>
                      <div className="font-mono text-[11px] text-slate-400">{d.category}</div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge tone={sevTone(d.severity)}>{d.risk_score}</Badge>
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Recent Audit Trail */}
      <Card>
        <CardHeader
          title="Recent Security & Auth Audit Events"
          subtitle="Immutable tenant audit log"
          action={<Activity className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="p-0">
          <div className="divide-y divide-soc-border">
            {(summaryQuery.data?.recent_audit_events ?? []).length === 0 ? (
              <div className="p-5 text-xs text-slate-400">No audit events recorded yet.</div>
            ) : (
              summaryQuery.data?.recent_audit_events.map((ev) => (
                <div key={ev.id} className="flex items-center justify-between px-5 py-3 text-xs">
                  <div>
                    <div className="font-mono font-medium text-slate-200">{ev.action}</div>
                    <div className="text-slate-400">{ev.actor_email ?? "system"}</div>
                  </div>
                  <div className="flex items-center gap-3">
                    <Badge tone={ev.outcome === "success" ? "ok" : "critical"}>{ev.outcome}</Badge>
                    <span className="text-slate-500">{formatTimestamp(ev.created_at)}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
