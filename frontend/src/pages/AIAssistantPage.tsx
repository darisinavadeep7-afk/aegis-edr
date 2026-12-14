import { useMutation, useQuery } from "@tanstack/react-query";
import { Bot, ShieldCheck } from "lucide-react";
import { FormEvent, useState } from "react";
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
import type { EndpointRow } from "@/pages/EndpointsPage";

interface AIAnalysisResponse {
  analysis: string;
  evidence_citations: Array<Record<string, unknown>>;
  mitre_mappings: Array<{ technique_id: string; technique_name: string; tactic: string }>;
  investigation_steps: string[];
  recommended_containment: string[];
  uncertainty_notes: string[];
  untrusted_telemetry_sanitized: boolean;
  human_authorization_required: boolean;
}

interface IncidentSummaryOption {
  id: string;
  title: string;
}

export function AIAssistantPage() {
  const [query, setQuery] = useState("Analyze current endpoint risk and recommend investigation steps");
  const [endpointId, setEndpointId] = useState("");
  const [incidentId, setIncidentId] = useState("");

  const endpointsQuery = useQuery({
    queryKey: ["ai-endpoints"],
    queryFn: () => apiFetch<EndpointRow[]>("/endpoints"),
  });

  const incidentsQuery = useQuery({
    queryKey: ["ai-incidents"],
    queryFn: () => apiFetch<IncidentSummaryOption[]>("/incidents"),
  });

  const analyzeMutation = useMutation({
    mutationFn: () =>
      apiFetch<AIAnalysisResponse>("/ai/analyze", {
        method: "POST",
        body: JSON.stringify({
          query,
          endpoint_id: endpointId || null,
          incident_id: incidentId || null,
        }),
      }),
  });

  const summarizeMutation = useMutation({
    mutationFn: () =>
      apiFetch<Record<string, unknown>>("/ai/summarize-incident", {
        method: "POST",
        body: JSON.stringify({
          incident_id: incidentId || incidentsQuery.data?.[0]?.id,
        }),
      }),
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    analyzeMutation.mutate();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">AI Security Assistant</h1>
          <p className="text-xs text-slate-400">
            Evidence-grounded alert explanation, endpoint summarization, and containment guidance.
            Treats telemetry as untrusted data and always requires human authorization.
          </p>
        </div>
        <Badge tone="ok">
          <ShieldCheck className="mr-1 h-3.5 w-3.5" />
          Human-Gated Containment
        </Badge>
      </div>

      <Card>
        <CardHeader
          title="Ask AegisEDR SOC Assistant"
          action={<Bot className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="space-y-4">
          <form onSubmit={handleSubmit} className="space-y-3">
            <div className="grid gap-3 md:grid-cols-2">
              <Select value={endpointId} onChange={(e) => setEndpointId(e.target.value)}>
                <option value="">Scope: All Tenant Endpoints</option>
                {(endpointsQuery.data ?? []).map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    Endpoint: {ep.hostname} ({ep.status})
                  </option>
                ))}
              </Select>
              <Select value={incidentId} onChange={(e) => setIncidentId(e.target.value)}>
                <option value="">Incident Context: None</option>
                {(incidentsQuery.data ?? []).map((inc) => (
                  <option key={inc.id} value={inc.id}>
                    Incident: {inc.title}
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex gap-2">
              <Input
                required
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Ask about alerts, process ancestry, MITRE mapping, or containment..."
              />
              <Button type="submit" disabled={analyzeMutation.isPending}>
                {analyzeMutation.isPending ? "Analyzing..." : "Analyze"}
              </Button>
              {(incidentsQuery.data ?? []).length > 0 && (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => summarizeMutation.mutate()}
                  disabled={summarizeMutation.isPending}
                >
                  Summarize Incident
                </Button>
              )}
            </div>
          </form>
        </CardContent>
      </Card>

      {analyzeMutation.data && (
        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader title="Grounded Analysis" />
            <CardContent className="space-y-3 text-xs">
              <div className="whitespace-pre-wrap rounded-lg border border-soc-border bg-soc-bg p-3 text-slate-200">
                {analyzeMutation.data.analysis}
              </div>
              {analyzeMutation.data.untrusted_telemetry_sanitized && (
                <Badge tone="high">Untrusted Prompt-Injection Patterns Sanitized</Badge>
              )}
              <div>
                <div className="font-semibold text-amber-300">Uncertainty &amp; Guardrails</div>
                <ul className="mt-1 list-disc pl-4 text-slate-300">
                  {analyzeMutation.data.uncertainty_notes.map((u, i) => (
                    <li key={i}>{u}</li>
                  ))}
                </ul>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader title="Citations, Steps &amp; Containment Guidance" />
            <CardContent className="space-y-3 text-xs">
              <div>
                <div className="font-semibold text-slate-200">Recommended Investigation Steps</div>
                <ul className="mt-1 list-disc pl-4 text-slate-300">
                  {analyzeMutation.data.investigation_steps.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="font-semibold text-slate-200">Containment Guidance</div>
                <ul className="mt-1 list-disc pl-4 text-sky-300">
                  {analyzeMutation.data.recommended_containment.map((c, i) => (
                    <li key={i}>{c}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="font-semibold text-slate-200">Platform Evidence Citations</div>
                <pre className="mt-1 max-h-48 overflow-auto rounded-lg border border-soc-border bg-soc-bg p-2.5 font-mono text-[11px] text-slate-300">
                  {JSON.stringify(analyzeMutation.data.evidence_citations, null, 2)}
                </pre>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {summarizeMutation.data && (
        <Card>
          <CardHeader title="Incident Executive Summary" />
          <CardContent>
            <pre className="max-h-64 overflow-auto rounded-lg border border-soc-border bg-soc-bg p-3 font-mono text-xs text-slate-200">
              {JSON.stringify(summarizeMutation.data, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
