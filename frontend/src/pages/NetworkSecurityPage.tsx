import { useQuery } from "@tanstack/react-query";
import { Network } from "lucide-react";
import { Badge, Card, CardContent, CardHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface NetworkThreats {
  total_connections_analyzed: number;
  external_destinations_count: number;
  malicious_connections: Array<{
    endpoint_id: string;
    remote_address: string;
    remote_port: number | null;
    process_name: string | null;
    source: string;
    connection_count: number;
  }>;
  beacon_candidates: Array<{
    endpoint_id: string;
    remote_address: string;
    remote_port: number | null;
    process_name: string | null;
    sample_count: number;
    mean_interval_seconds: number;
    jitter_cv: number;
  }>;
  top_external_destinations: Array<{
    endpoint_id: string;
    remote_address: string;
    remote_port: number | null;
    process_name: string | null;
    connection_count: number;
    known_malicious: boolean;
  }>;
}

export function NetworkSecurityPage() {
  const query = useQuery({
    queryKey: ["network-threats"],
    queryFn: () => apiFetch<NetworkThreats>("/network/threats"),
  });

  const d = query.data;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Network Threat &amp; Beacon Detection</h1>
        <p className="text-xs text-slate-400">
          Monitors outbound connections, threat-intelligence IP hits, and periodic C2-like beacon
          intervals.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-4">
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">Connections (24h)</div>
            <div className="mt-1 text-2xl font-bold text-slate-100">
              {d?.total_connections_analyzed ?? 0}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">External Destinations</div>
            <div className="mt-1 text-2xl font-bold text-slate-100">
              {d?.external_destinations_count ?? 0}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">Known Malicious Hits</div>
            <div className="mt-1 text-2xl font-bold text-red-400">
              {d?.malicious_connections.length ?? 0}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">Beacon Candidates</div>
            <div className="mt-1 text-2xl font-bold text-amber-400">
              {d?.beacon_candidates.length ?? 0}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Beacon-Like Periodic Communication Candidates"
          subtitle="Repeated external connections with low interval jitter (CV <= 0.25)"
          action={<Network className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Destination</th>
                <th className="px-4 py-2.5">Process</th>
                <th className="px-4 py-2.5">Samples</th>
                <th className="px-4 py-2.5">Mean Interval</th>
                <th className="px-4 py-2.5">Jitter CV</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(d?.beacon_candidates ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-5 text-center text-slate-400">
                    No periodic beacon candidates detected.
                  </td>
                </tr>
              ) : (
                d?.beacon_candidates.map((b, i) => (
                  <tr key={i}>
                    <td className="px-4 py-2.5 font-mono text-amber-300">
                      {b.remote_address}:{b.remote_port ?? "—"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{b.process_name ?? "unknown"}</td>
                    <td className="px-4 py-2.5">{b.sample_count}</td>
                    <td className="px-4 py-2.5 font-mono">{b.mean_interval_seconds}s</td>
                    <td className="px-4 py-2.5 font-mono">{b.jitter_cv}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader title="Top External Destinations" />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Destination</th>
                <th className="px-4 py-2.5">Process</th>
                <th className="px-4 py-2.5">Count</th>
                <th className="px-4 py-2.5">Intel Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(d?.top_external_destinations ?? []).map((dest, i) => (
                <tr key={i}>
                  <td className="px-4 py-2.5 font-mono text-slate-200">
                    {dest.remote_address}:{dest.remote_port ?? "—"}
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">{dest.process_name ?? "—"}</td>
                  <td className="px-4 py-2.5">{dest.connection_count}</td>
                  <td className="px-4 py-2.5">
                    <Badge tone={dest.known_malicious ? "critical" : "neutral"}>
                      {dest.known_malicious ? "Malicious Intel Hit" : "Unlisted"}
                    </Badge>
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
