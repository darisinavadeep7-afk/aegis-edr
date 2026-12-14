import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderLock } from "lucide-react";
import { Badge, Button, Card, CardContent, CardHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface RansomwareActivity {
  endpoints: Array<{
    endpoint_id: string;
    hostname: string;
    behavioral_score: number;
    severity: string;
    metrics: {
      rapid_writes: number;
      renames: number;
      deletions: number;
      suspicious_extension_count: number;
      unique_directories_touched: number;
    };
    reasons: string[];
    containment_recommendation: string;
  }>;
  detections: Array<{
    id: string;
    endpoint_id: string;
    severity: string;
    risk_score: number;
    explanation: string;
    last_seen_at: string;
  }>;
}

export function RansomwarePage() {
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["ransomware-activity"],
    queryFn: () => apiFetch<RansomwareActivity>("/ransomware/activity"),
  });

  const evalMutation = useMutation({
    mutationFn: (endpointId: string) =>
      apiFetch(`/ransomware/evaluate/${endpointId}`, { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["ransomware-activity"] }),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Ransomware Behavioral Protection</h1>
        <p className="text-xs text-slate-400">
          Monitors rapid file writes, bulk renames, extension churn, and multi-directory spread.
          Evidence is preserved; user files are never deleted automatically.
        </p>
      </div>

      <Card>
        <CardHeader
          title="Endpoint File Behavior Posture (15m Window)"
          action={<FolderLock className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Endpoint</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Writes / Renames / Deletes</th>
                <th className="px-4 py-3">Ext Hits / Dirs</th>
                <th className="px-4 py-3">Recommendation</th>
                <th className="px-4 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(query.data?.endpoints ?? []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-5 text-center text-slate-400">
                    No enrolled endpoints to evaluate yet.
                  </td>
                </tr>
              ) : (
                query.data?.endpoints.map((ep) => (
                  <tr key={ep.endpoint_id}>
                    <td className="px-4 py-3 font-medium text-slate-200">{ep.hostname}</td>
                    <td className="px-4 py-3">
                      <Badge tone={ep.behavioral_score >= 60 ? "critical" : "ok"}>
                        {ep.behavioral_score}/100
                      </Badge>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {ep.metrics.rapid_writes} / {ep.metrics.renames} / {ep.metrics.deletions}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {ep.metrics.suspicious_extension_count} /{" "}
                      {ep.metrics.unique_directories_touched}
                    </td>
                    <td className="px-4 py-3 text-slate-400">{ep.containment_recommendation}</td>
                    <td className="px-4 py-3">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => evalMutation.mutate(ep.endpoint_id)}
                      >
                        Re-Evaluate
                      </Button>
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
