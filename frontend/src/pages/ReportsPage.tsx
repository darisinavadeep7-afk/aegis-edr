import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileBarChart2 } from "lucide-react";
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
import { apiFetch, getStoredTokens } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";

interface ReportRow {
  id: string;
  title: string;
  report_type: string;
  output_format: string;
  status: string;
  created_at: string;
}

const REPORT_TYPES = [
  "daily_security",
  "weekly_threat",
  "monthly_security",
  "endpoint_health",
  "incident_summary",
  "malware_detection",
  "ransomware_activity",
  "mitre_coverage",
  "response_effectiveness",
];

export function ReportsPage() {
  const { hasPermission } = useAuth();
  const qc = useQueryClient();

  const [title, setTitle] = useState("Daily SOC Security Posture");
  const [reportType, setReportType] = useState("daily_security");
  const [outputFormat, setOutputFormat] = useState("pdf");
  const [severity, setSeverity] = useState("");

  const listQuery = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiFetch<ReportRow[]>("/reports"),
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      apiFetch("/reports", {
        method: "POST",
        body: JSON.stringify({
          title,
          report_type: reportType,
          output_format: outputFormat,
          filters: severity ? { severity } : {},
        }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["reports"] }),
  });

  const handleDownload = async (report: ReportRow) => {
    const base = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";
    const { accessToken } = getStoredTokens();
    const res = await fetch(`${base}/reports/${report.id}/download`, {
      headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${report.report_type}.${report.output_format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Security Reports &amp; Exports</h1>
        <p className="text-xs text-slate-400">
          Generate tenant-isolated PDF and CSV executive, endpoint health, MITRE ATT&amp;CK, and
          incident reports.
        </p>
      </div>

      {hasPermission("reports:write") && (
        <Card>
          <CardHeader
            title="Generate Report"
            action={<FileBarChart2 className="h-4 w-4 text-sky-400" />}
          />
          <CardContent>
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                generateMutation.mutate();
              }}
              className="grid gap-3 md:grid-cols-5"
            >
              <Input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Report Title"
              />
              <Select value={reportType} onChange={(e) => setReportType(e.target.value)}>
                {REPORT_TYPES.map((rt) => (
                  <option key={rt} value={rt}>
                    {rt}
                  </option>
                ))}
              </Select>
              <Select value={outputFormat} onChange={(e) => setOutputFormat(e.target.value)}>
                <option value="pdf">PDF</option>
                <option value="csv">CSV</option>
              </Select>
              <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
              </Select>
              <Button type="submit" disabled={generateMutation.isPending}>
                {generateMutation.isPending ? "Generating..." : "Generate"}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader title="Generated Reports" />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Format</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-4 py-3">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(listQuery.data ?? []).map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-3 font-medium text-slate-200">{r.title}</td>
                  <td className="px-4 py-3 font-mono text-sky-300">{r.report_type}</td>
                  <td className="px-4 py-3 uppercase">
                    <Badge tone="info">{r.output_format}</Badge>
                  </td>
                  <td className="px-4 py-3 text-slate-400">{formatTimestamp(r.created_at)}</td>
                  <td className="px-4 py-3">
                    <Button size="sm" variant="secondary" onClick={() => void handleDownload(r)}>
                      <Download className="h-3.5 w-3.5" />
                      Download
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
