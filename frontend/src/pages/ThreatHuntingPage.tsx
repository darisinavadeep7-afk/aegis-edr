import { useQuery } from "@tanstack/react-query";
import { Crosshair, Search } from "lucide-react";
import { FormEvent, useState } from "react";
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
import { formatTimestamp } from "@/lib/utils";

interface HuntResponse {
  backend: string;
  results: Array<{
    id: string;
    endpoint_id: string;
    event_type: string;
    severity: string;
    source: string;
    occurred_at: string;
    payload: Record<string, unknown>;
  }>;
}

export function ThreatHuntingPage() {
  const [queryInput, setQueryInput] = useState("");
  const [activeQuery, setActiveQuery] = useState("");
  const [eventType, setEventType] = useState("");

  const huntQuery = useQuery({
    queryKey: ["threat-hunting", activeQuery, eventType],
    queryFn: () => {
      const params = new URLSearchParams();
      if (activeQuery.trim()) params.set("q", activeQuery.trim());
      if (eventType) params.set("event_type", eventType);
      const qs = params.toString();
      return apiFetch<HuntResponse>(`/hunting/search${qs ? `?${qs}` : ""}`);
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setActiveQuery(queryInput);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Threat Hunting</h1>
          <p className="text-xs text-slate-400">
            Query process command lines, SHA-256 hashes, remote IPs, and file paths across
            ingested endpoint telemetry.
          </p>
        </div>
        {huntQuery.data && (
          <Badge tone="info">Search Backend: {huntQuery.data.backend}</Badge>
        )}
      </div>

      <Card>
        <CardContent>
          <form onSubmit={handleSubmit} className="flex flex-wrap gap-3">
            <div className="relative flex-1 min-w-[240px]">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <Input
                className="pl-9"
                placeholder="Search e.g. powershell, -EncodedCommand, 4444, /tmp/, SHA-256..."
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
              />
            </div>
            <Select
              className="w-44"
              value={eventType}
              onChange={(e) => setEventType(e.target.value)}
            >
              <option value="">All Event Types</option>
              <option value="process">Process</option>
              <option value="network">Network</option>
              <option value="file">File</option>
              <option value="security">Security</option>
            </Select>
            <Button type="submit">Run Hunt Query</Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader
          title="Matching Telemetry"
          subtitle={`${huntQuery.data?.results.length ?? 0} matching event(s)`}
          action={<Crosshair className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Endpoint</th>
                <th className="px-4 py-3">Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(huntQuery.data?.results ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                    No telemetry records matched your query.
                  </td>
                </tr>
              ) : (
                huntQuery.data?.results.map((r) => (
                  <tr key={r.id} className="hover:bg-soc-panel/30">
                    <td className="px-4 py-3 text-slate-400">{formatTimestamp(r.occurred_at)}</td>
                    <td className="px-4 py-3">
                      <Badge tone="info">{r.event_type}</Badge>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{r.source}</td>
                    <td className="px-4 py-3 font-mono">
                      <Link to={`/endpoints/${r.endpoint_id}`} className="text-sky-300 hover:underline">
                        {r.endpoint_id.slice(0, 8)}...
                      </Link>
                    </td>
                    <td className="px-4 py-3 max-w-lg truncate font-mono text-slate-300">
                      {JSON.stringify(r.payload)}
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
