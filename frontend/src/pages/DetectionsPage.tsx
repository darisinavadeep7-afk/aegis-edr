import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BrainCircuit, Radar, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  Select,
} from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";

interface DetectionRow {
  id: string;
  endpoint_id: string;
  category: string;
  severity: string;
  risk_score: number;
  confidence: number;
  explanation: string;
  evidence: Record<string, unknown>;
  recommended_action: string;
  last_seen_at: string;
}

interface RuleRow {
  id: string;
  name: string;
  category: string;
  severity: string;
  mitre_tactic: string | null;
  mitre_technique_id: string | null;
  mitre_technique_name: string | null;
  description: string;
  is_enabled: boolean;
}

interface AIModelRow {
  id: string;
  name: string;
  version: string;
  algorithm: string;
  status: string;
  metrics: {
    precision?: number;
    recall?: number;
    f1_score?: number;
    false_positive_rate?: number;
    false_negative_rate?: number;
    training_samples?: number;
  };
  deployed_at: string | null;
  created_at: string;
}

interface DriftReport {
  model_version?: string;
  drift_detected: boolean;
  mean_z_shift?: number;
  samples_analyzed?: number;
}

export function DetectionsPage() {
  const { user } = useAuth();
  const qc = useQueryClient();

  const [tab, setTab] = useState<"detections" | "rules" | "models">("detections");
  const [severity, setSeverity] = useState("");
  const [selected, setSelected] = useState<DetectionRow | null>(null);

  const detQuery = useQuery({
    queryKey: ["detections", severity],
    queryFn: () => {
      const qs = severity ? `?severity=${severity}` : "";
      return apiFetch<DetectionRow[]>(`/detections${qs}`);
    },
  });

  const rulesQuery = useQuery({
    queryKey: ["detection-rules"],
    queryFn: () => apiFetch<RuleRow[]>("/rules"),
    enabled: tab === "rules",
  });

  const modelsQuery = useQuery({
    queryKey: ["ml-models"],
    queryFn: () => apiFetch<AIModelRow[]>("/ml/models"),
    enabled: tab === "models",
  });

  const driftQuery = useQuery({
    queryKey: ["ml-drift"],
    queryFn: () => apiFetch<DriftReport>("/ml/drift"),
    enabled: tab === "models",
  });

  const toggleRuleMutation = useMutation({
    mutationFn: ({ id, is_enabled }: { id: string; is_enabled: boolean }) =>
      apiFetch(`/rules/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["detection-rules"] }),
  });

  const trainMutation = useMutation({
    mutationFn: () =>
      apiFetch("/ml/train", {
        method: "POST",
        body: JSON.stringify({ auto_deploy: false }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["ml-models"] }),
  });

  const deployMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/ml/models/${id}/deploy`, { method: "POST" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["ml-models"] });
      void qc.invalidateQueries({ queryKey: ["ml-drift"] });
    },
  });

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
          <h1 className="text-xl font-bold text-slate-100">AI &amp; Rule-Based Threat Detections</h1>
          <p className="text-xs text-slate-400">
            Explainable 0–100 hybrid risk scoring combining deterministic rules and Isolation Forest
            behavioral baselines.
          </p>
        </div>
        <div className="flex gap-1 rounded-lg border border-soc-border bg-soc-surface p-1 text-xs">
          <button
            onClick={() => setTab("detections")}
            className={`flex items-center gap-1.5 rounded px-3 py-1.5 ${
              tab === "detections" ? "bg-soc-panel text-sky-300" : "text-slate-400"
            }`}
          >
            <Radar className="h-3.5 w-3.5" />
            Detections
          </button>
          <button
            onClick={() => setTab("rules")}
            className={`flex items-center gap-1.5 rounded px-3 py-1.5 ${
              tab === "rules" ? "bg-soc-panel text-sky-300" : "text-slate-400"
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Rules
          </button>
          <button
            onClick={() => setTab("models")}
            className={`flex items-center gap-1.5 rounded px-3 py-1.5 ${
              tab === "models" ? "bg-soc-panel text-sky-300" : "text-slate-400"
            }`}
          >
            <BrainCircuit className="h-3.5 w-3.5" />
            AI Models &amp; Drift
          </button>
        </div>
      </div>

      {tab === "detections" && (
        <>
          <Card>
            <CardContent className="flex items-center gap-3">
              <Select
                className="w-48"
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
              >
                <option value="">All Severities</option>
                <option value="critical">Critical (80–100)</option>
                <option value="high">High (60–79)</option>
                <option value="medium">Medium (40–59)</option>
                <option value="low">Low (20–39)</option>
                <option value="informational">Informational (0–19)</option>
              </Select>
            </CardContent>
          </Card>

          <div className="grid gap-6 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader
                title="Detection Results"
                subtitle={`${detQuery.data?.length ?? 0} detection(s)`}
              />
              <CardContent className="overflow-x-auto p-0">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                    <tr>
                      <th className="px-4 py-3">Severity / Score</th>
                      <th className="px-4 py-3">Category</th>
                      <th className="px-4 py-3">Explanation</th>
                      <th className="px-4 py-3">Confidence</th>
                      <th className="px-4 py-3">Seen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border">
                    {(detQuery.data ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                          No threat detections triggered yet.
                        </td>
                      </tr>
                    ) : (
                      detQuery.data?.map((d) => (
                        <tr
                          key={d.id}
                          onClick={() => setSelected(d)}
                          className="cursor-pointer hover:bg-soc-panel/40"
                        >
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-2">
                              <Badge tone={sevTone(d.severity)}>{d.severity}</Badge>
                              <span className="font-mono font-bold text-slate-100">
                                {d.risk_score}
                              </span>
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-sky-300">{d.category}</td>
                          <td className="px-4 py-3 max-w-sm truncate text-slate-200">
                            {d.explanation}
                          </td>
                          <td className="px-4 py-3 text-slate-300">
                            {Math.round(d.confidence * 100)}%
                          </td>
                          <td className="px-4 py-3 text-slate-400">
                            {formatTimestamp(d.last_seen_at)}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </CardContent>
            </Card>

            <Card>
              <CardHeader
                title="Explainable Evidence"
                subtitle="Select a detection to inspect supporting artifacts"
              />
              <CardContent className="space-y-3 text-xs">
                {!selected ? (
                  <p className="text-slate-400">
                    Click any detection row to inspect its full explanation, MITRE ATT&amp;CK
                    context, AI score, and recommended response action.
                  </p>
                ) : (
                  <>
                    <div className="flex items-center justify-between">
                      <Badge tone={sevTone(selected.severity)}>
                        {selected.severity} ({selected.risk_score}/100)
                      </Badge>
                      <Link
                        to={`/endpoints/${selected.endpoint_id}`}
                        className="text-sky-300 hover:underline"
                      >
                        View Endpoint
                      </Link>
                    </div>
                    <div className="rounded-lg border border-soc-border bg-soc-bg p-3 text-slate-200">
                      {selected.explanation}
                    </div>
                    <div>
                      <div className="font-semibold text-slate-300">Recommended Action</div>
                      <div className="mt-1 font-mono text-amber-300">
                        {selected.recommended_action}
                      </div>
                    </div>
                    <div>
                      <div className="font-semibold text-slate-300">Supporting Evidence</div>
                      <pre className="mt-1 max-h-64 overflow-auto rounded-lg border border-soc-border bg-soc-bg p-2.5 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(selected.evidence, null, 2)}
                      </pre>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          </div>
        </>
      )}

      {tab === "rules" && (
        <Card>
          <CardHeader
            title="Deterministic Detection Rules"
            subtitle="MITRE ATT&CK-mapped behavioral rules"
          />
          <CardContent className="overflow-x-auto p-0">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                <tr>
                  <th className="px-4 py-3">Rule Name</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">MITRE ATT&amp;CK</th>
                  <th className="px-4 py-3">State</th>
                  {user?.role === "super_admin" && <th className="px-4 py-3">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {(rulesQuery.data ?? []).map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-200">{r.name}</div>
                      <div className="text-slate-400">{r.description}</div>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={sevTone(r.severity)}>{r.severity}</Badge>
                    </td>
                    <td className="px-4 py-3 font-mono text-sky-300">
                      {r.mitre_technique_id
                        ? `${r.mitre_technique_id} (${r.mitre_tactic})`
                        : "—"}
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={r.is_enabled ? "ok" : "neutral"}>
                        {r.is_enabled ? "Enabled" : "Disabled"}
                      </Badge>
                    </td>
                    {user?.role === "super_admin" && (
                      <td className="px-4 py-3">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() =>
                            toggleRuleMutation.mutate({ id: r.id, is_enabled: !r.is_enabled })
                          }
                        >
                          {r.is_enabled ? "Disable" : "Enable"}
                        </Button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}

      {tab === "models" && (
        <div className="space-y-4">
          <Card>
            <CardHeader
              title="Behavioral Drift Monitor"
              subtitle="Feature distribution shift vs active Isolation Forest training baseline"
              action={
                user?.role === "super_admin" && (
                  <Button
                    size="sm"
                    onClick={() => trainMutation.mutate()}
                    disabled={trainMutation.isPending}
                  >
                    {trainMutation.isPending ? "Training..." : "Train New Model Version"}
                  </Button>
                )
              }
            />
            <CardContent className="flex flex-wrap gap-6 text-xs">
              <div>
                <div className="text-slate-400">Active Version</div>
                <div className="mt-1 font-mono text-sm font-semibold text-slate-100">
                  {driftQuery.data?.model_version ?? "—"}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Drift Status</div>
                <div className="mt-1">
                  <Badge tone={driftQuery.data?.drift_detected ? "high" : "ok"}>
                    {driftQuery.data?.drift_detected ? "Drift Detected" : "Nominal"}
                  </Badge>
                </div>
              </div>
              <div>
                <div className="text-slate-400">Mean Z-Shift</div>
                <div className="mt-1 font-mono text-sm text-slate-200">
                  {driftQuery.data?.mean_z_shift ?? 0}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Endpoints Analyzed</div>
                <div className="mt-1 font-mono text-sm text-slate-200">
                  {driftQuery.data?.samples_analyzed ?? 0}
                </div>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader title="Model Lifecycle & Validation Metrics" />
            <CardContent className="overflow-x-auto p-0">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Model / Version</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Precision / Recall / F1</th>
                    <th className="px-4 py-3">FPR / FNR</th>
                    <th className="px-4 py-3">Created</th>
                    {user?.role === "super_admin" && <th className="px-4 py-3">Action</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {(modelsQuery.data ?? []).map((m) => (
                    <tr key={m.id}>
                      <td className="px-4 py-3 font-medium text-slate-200">
                        {m.name} <span className="font-mono text-sky-300">v{m.version}</span>
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone={m.status === "active" ? "ok" : "neutral"}>{m.status}</Badge>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {m.metrics.precision ?? "—"} / {m.metrics.recall ?? "—"} /{" "}
                        {m.metrics.f1_score ?? "—"}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-400">
                        {m.metrics.false_positive_rate ?? "—"} /{" "}
                        {m.metrics.false_negative_rate ?? "—"}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatTimestamp(m.created_at)}
                      </td>
                      {user?.role === "super_admin" && (
                        <td className="px-4 py-3">
                          {m.status !== "active" && (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => deployMutation.mutate(m.id)}
                            >
                              {m.status === "retired" ? "Rollback" : "Deploy"}
                            </Button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
