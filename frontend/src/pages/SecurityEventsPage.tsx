import { useQuery } from "@tanstack/react-query";
import { Activity } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, CardContent, CardHeader, Select } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";
import { formatTimestamp } from "@/lib/utils";

interface SecurityEventRow {
  id: string;
  endpoint_id: string;
  event_type: string;
  severity: string;
  source: string;
  nonce: string;
  occurred_at: string;
  payload: Record<string, unknown>;
}

export function SecurityEventsPage() {
  const [eventType, setEventType] = useState("");
  const [severity, setSeverity] = useState("");

  const eventsQuery = useQuery({
    queryKey: ["security-events", eventType, severity],
    queryFn: () => {
      const params = new URLSearchParams({ limit: "100" });
      if (eventType) params.set("event_type", eventType);
      if (severity) params.set("severity", severity);
      return apiFetch<SecurityEventRow[]>(`/events?${params.toString()}`);
    },
  });

  const severityTone = (sev: string) => {
    if (sev === "critical") return "critical";
    if (sev === "high") return "high";
    if (sev === "medium") return "medium";
    if (sev === "low") return "low";
    return "neutral";
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Security Telemetry Events</h1>
        <p className="text-xs text-slate-400">
          Replay-protected telemetry stream ingested from enrolled endpoint agents.
        </p>
      </div>

      <Card>
        <CardContent className="flex flex-wrap gap-3">
          <Select className="w-48" value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">All Event Types</option>
            <option value="process">Process</option>
            <option value="network">Network</option>
            <option value="file">File</option>
            <option value="security">Security</option>
          </Select>
          <Select className="w-48" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        <CardHeader
          title="Ingested Event Stream"
          subtitle={`${eventsQuery.data?.length ?? 0} event(s)`}
          action={<Activity className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Occurred At</th>
                <th className="px-4 py-3 font-medium">Type</th>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium">Source</th>
                <th className="px-4 py-3 font-medium">Endpoint</th>
                <th className="px-4 py-3 font-medium">Payload Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(eventsQuery.data ?? []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                    No telemetry events ingested yet.
                  </td>
                </tr>
              ) : (
                eventsQuery.data?.map((ev) => (
                  <tr key={ev.id} className="hover:bg-soc-panel/30">
                    <td className="px-4 py-3 text-slate-400">{formatTimestamp(ev.occurred_at)}</td>
                    <td className="px-4 py-3">
                      <Badge tone="info">{ev.event_type}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={severityTone(ev.severity)}>{ev.severity}</Badge>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{ev.source}</td>
                    <td className="px-4 py-3 font-mono">
                      <Link to={`/endpoints/${ev.endpoint_id}`} className="text-sky-300 hover:underline">
                        {ev.endpoint_id.slice(0, 8)}...
                      </Link>
                    </td>
                    <td className="px-4 py-3 max-w-md truncate font-mono text-slate-400">
                      {JSON.stringify(ev.payload)}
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
