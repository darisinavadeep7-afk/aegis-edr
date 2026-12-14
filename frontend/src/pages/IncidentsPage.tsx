import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Flame } from "lucide-react";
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
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";

interface IncidentRow {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  root_cause_hypothesis: string | null;
  analyst_notes: Array<{ author_email: string; note: string; created_at: string }>;
  created_at: string;
}

interface TimelineItem {
  timestamp: string;
  type: string;
  title: string;
  details: string;
}

const STATUSES = ["new", "investigating", "contained", "resolved", "closed", "false_positive"];

export function IncidentsPage() {
  const { hasPermission } = useAuth();
  const qc = useQueryClient();

  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("high");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [noteText, setNoteText] = useState("");

  const listQuery = useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<IncidentRow[]>("/incidents"),
  });

  const timelineQuery = useQuery({
    queryKey: ["incident-timeline", selectedId],
    queryFn: () => apiFetch<TimelineItem[]>(`/incidents/${selectedId}/timeline`),
    enabled: Boolean(selectedId),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch<IncidentRow>("/incidents", {
        method: "POST",
        body: JSON.stringify({ title, description, severity }),
      }),
    onSuccess: (inc) => {
      setTitle("");
      setDescription("");
      setSelectedId(inc.id);
      void qc.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  const correlateMutation = useMutation({
    mutationFn: () => apiFetch<IncidentRow[]>("/incidents/correlate", { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["incidents"] }),
  });

  const updateMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      apiFetch(`/incidents/${selectedId}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    onSuccess: () => {
      setNoteText("");
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: ["incident-timeline", selectedId] });
    },
  });

  const selectedIncident = (listQuery.data ?? []).find((i) => i.id === selectedId) ?? null;
  const canWrite = hasPermission("incidents:write");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Incident Management</h1>
          <p className="text-xs text-slate-400">
            Alert correlation, investigation timelines, root-cause hypotheses, and audit-logged
            containment tracking.
          </p>
        </div>
        {canWrite && (
          <Button
            size="sm"
            variant="secondary"
            onClick={() => correlateMutation.mutate()}
            disabled={correlateMutation.isPending}
          >
            Auto-Correlate Open Alerts
          </Button>
        )}
      </div>

      {canWrite && (
        <Card>
          <CardHeader title="Open New Incident" action={<Flame className="h-4 w-4 text-orange-400" />} />
          <CardContent>
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                createMutation.mutate();
              }}
              className="grid gap-3 md:grid-cols-4"
            >
              <Input
                required
                placeholder="Incident Title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
              <Input
                placeholder="Initial Description"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
              <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Button type="submit">Create Incident</Button>
            </form>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Incidents" />
          <CardContent className="overflow-x-auto p-0">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Title</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {(listQuery.data ?? []).map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => setSelectedId(inc.id)}
                    className="cursor-pointer hover:bg-soc-panel/40"
                  >
                    <td className="px-4 py-2.5 font-medium text-sky-300">{inc.title}</td>
                    <td className="px-4 py-2.5">
                      <Badge tone={inc.severity === "critical" ? "critical" : "high"}>
                        {inc.severity}
                      </Badge>
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone="info">{inc.status}</Badge>
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      {formatTimestamp(inc.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader title="Investigation Timeline & Notes" />
          <CardContent className="space-y-4 text-xs">
            {!selectedIncident ? (
              <p className="text-slate-400">Select an incident to investigate.</p>
            ) : (
              <>
                {canWrite && (
                  <div className="space-y-2">
                    <Select
                      value={selectedIncident.status}
                      onChange={(e) => updateMutation.mutate({ status: e.target.value })}
                    >
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </Select>
                    <form
                      onSubmit={(e: FormEvent) => {
                        e.preventDefault();
                        if (noteText.trim()) updateMutation.mutate({ append_note: noteText });
                      }}
                      className="flex gap-2"
                    >
                      <Input
                        placeholder="Add analyst note..."
                        value={noteText}
                        onChange={(e) => setNoteText(e.target.value)}
                      />
                      <Button size="sm" type="submit">
                        Save
                      </Button>
                    </form>
                  </div>
                )}
                <div className="max-h-72 space-y-2 overflow-y-auto">
                  {(timelineQuery.data ?? []).map((t, i) => (
                    <div key={i} className="rounded border border-soc-border bg-soc-bg p-2.5">
                      <div className="font-semibold text-slate-200">{t.title}</div>
                      <div className="text-slate-400">{t.details}</div>
                      <div className="mt-1 text-[10px] text-slate-500">
                        {formatTimestamp(t.timestamp)}
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
