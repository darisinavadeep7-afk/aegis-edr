import { useQuery } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { Badge, Card, CardContent, CardHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface MitreCoverage {
  attack_version: string;
  total_techniques: number;
  covered_techniques: number;
  coverage_percent: number;
  techniques: Array<{
    technique_id: string;
    technique_name: string;
    tactic: string;
    covered: boolean;
    detection_count: number;
    rules: Array<{
      id: string;
      name: string;
      severity: string;
      is_enabled: boolean;
      behavioral_reason: string;
    }>;
  }>;
}

export function MitreAttackPage() {
  const query = useQuery({
    queryKey: ["mitre-coverage"],
    queryFn: () => apiFetch<MitreCoverage>("/mitre/coverage"),
  });

  const d = query.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">MITRE ATT&amp;CK Coverage</h1>
          <p className="text-xs text-slate-400">
            Version-controlled ATT&amp;CK mappings backed by documented behavioral rules.
          </p>
        </div>
        {d && <Badge tone="info">ATT&amp;CK v{d.attack_version}</Badge>}
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">Technique Coverage</div>
            <div className="mt-1 text-2xl font-bold text-emerald-400">
              {d ? `${d.coverage_percent}%` : "—"}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">Covered Techniques</div>
            <div className="mt-1 text-2xl font-bold text-slate-100">
              {d ? `${d.covered_techniques} / ${d.total_techniques}` : "—"}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent>
            <div className="text-xs text-slate-400">Catalog Version</div>
            <div className="mt-1 text-2xl font-bold text-sky-400">
              {d ? `v${d.attack_version}` : "—"}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Technique Matrix"
          action={<ShieldCheck className="h-4 w-4 text-emerald-400" />}
        />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Technique</th>
                <th className="px-4 py-3">Tactic</th>
                <th className="px-4 py-3">Coverage</th>
                <th className="px-4 py-3">Mapped Rules &amp; Behavioral Reason</th>
                <th className="px-4 py-3">Detections</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(d?.techniques ?? []).map((t) => (
                <tr key={t.technique_id}>
                  <td className="px-4 py-3">
                    <div className="font-mono font-semibold text-sky-300">{t.technique_id}</div>
                    <div className="text-slate-200">{t.technique_name}</div>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{t.tactic}</td>
                  <td className="px-4 py-3">
                    <Badge tone={t.covered ? "ok" : "neutral"}>
                      {t.covered ? "Covered" : "Gap"}
                    </Badge>
                  </td>
                  <td className="px-4 py-3 space-y-1">
                    {t.rules.length === 0 ? (
                      <span className="text-slate-500">No active rule mapped</span>
                    ) : (
                      t.rules.map((r) => (
                        <div key={r.id}>
                          <span className="font-medium text-slate-200">{r.name}:</span>{" "}
                          <span className="text-slate-400">{r.behavioral_reason}</span>
                        </div>
                      ))
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono font-bold text-slate-100">
                    {t.detection_count}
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
