import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, Trash2 } from "lucide-react";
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
import { formatTimestamp } from "@/lib/utils";

interface IndicatorRow {
  id: string;
  indicator_value: string;
  indicator_type: string;
  source: string;
  is_verified_intel: boolean;
  confidence: number;
  last_seen_at: string;
}

export function ThreatIntelPage() {
  const qc = useQueryClient();
  const [value, setValue] = useState("");
  const [indType, setIndType] = useState("ip");
  const [source, setSource] = useState("SOC-Verified-Feed");
  const [stixJson, setStixJson] = useState(
    JSON.stringify(
      {
        type: "bundle",
        objects: [
          {
            type: "indicator",
            pattern: "[ipv4-addr:value = '198.51.100.77']",
            confidence: 90,
          },
        ],
      },
      null,
      2
    )
  );
  const [importRes, setImportRes] = useState<string | null>(null);

  const listQuery = useQuery({
    queryKey: ["threat-intel"],
    queryFn: () => apiFetch<IndicatorRow[]>("/threat-intel/indicators"),
  });

  const addMutation = useMutation({
    mutationFn: () =>
      apiFetch("/threat-intel/indicators", {
        method: "POST",
        body: JSON.stringify({
          indicator_value: value,
          indicator_type: indType,
          source,
          is_verified_intel: true,
        }),
      }),
    onSuccess: () => {
      setValue("");
      void qc.invalidateQueries({ queryKey: ["threat-intel"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/threat-intel/indicators/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["threat-intel"] }),
  });

  const stixMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ imported: number; skipped: number }>("/threat-intel/stix/import", {
        method: "POST",
        body: JSON.stringify({
          source_name: "STIX-2.1-Upload",
          bundle: JSON.parse(stixJson),
        }),
      }),
    onSuccess: (res) => {
      setImportRes(`Imported ${res.imported} indicator(s), skipped ${res.skipped}.`);
      void qc.invalidateQueries({ queryKey: ["threat-intel"] });
    },
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Threat Intelligence &amp; STIX 2.1</h1>
        <p className="text-xs text-slate-400">
          Manage IP, domain, URL, and SHA-256 indicators. Verified intelligence is separated from
          internally observed suspicious indicators.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Add Threat Indicator" action={<Globe className="h-4 w-4 text-sky-400" />} />
          <CardContent>
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                addMutation.mutate();
              }}
              className="space-y-3"
            >
              <Input
                required
                placeholder="Indicator value (IP, domain, SHA-256, URL)"
                value={value}
                onChange={(e) => setValue(e.target.value)}
              />
              <div className="grid grid-cols-2 gap-3">
                <Select value={indType} onChange={(e) => setIndType(e.target.value)}>
                  <option value="ip">IP Address</option>
                  <option value="domain">Domain</option>
                  <option value="sha256">SHA-256 Hash</option>
                  <option value="url">URL</option>
                </Select>
                <Input
                  required
                  placeholder="Source"
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                />
              </div>
              <Button type="submit" disabled={addMutation.isPending}>
                Save Indicator
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader title="STIX 2.1 Bundle Ingestion" />
          <CardContent className="space-y-3">
            <textarea
              className="h-28 w-full rounded-lg border border-soc-border bg-soc-bg p-3 font-mono text-xs text-slate-200"
              value={stixJson}
              onChange={(e) => setStixJson(e.target.value)}
            />
            <div className="flex items-center justify-between">
              <Button size="sm" onClick={() => stixMutation.mutate()}>
                Import STIX Bundle
              </Button>
              {importRes && <span className="text-xs text-emerald-300">{importRes}</span>}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader title="Stored Indicators" />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Value</th>
                <th className="px-4 py-2.5">Type</th>
                <th className="px-4 py-2.5">Source</th>
                <th className="px-4 py-2.5">Provenance</th>
                <th className="px-4 py-2.5">Last Seen</th>
                <th className="px-4 py-2.5">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(listQuery.data ?? []).map((ind) => (
                <tr key={ind.id}>
                  <td className="px-4 py-2.5 font-mono text-slate-200">{ind.indicator_value}</td>
                  <td className="px-4 py-2.5">
                    <Badge tone="info">{ind.indicator_type}</Badge>
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">{ind.source}</td>
                  <td className="px-4 py-2.5">
                    <Badge tone={ind.is_verified_intel ? "ok" : "medium"}>
                      {ind.is_verified_intel ? "Verified Intel" : "Internal"}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">
                    {formatTimestamp(ind.last_seen_at)}
                  </td>
                  <td className="px-4 py-2.5">
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => deleteMutation.mutate(ind.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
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
