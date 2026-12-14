import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2 } from "lucide-react";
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
import { ApiError, apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";

interface OrganizationRow {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
  max_endpoints: number;
  retention_days: number;
  response_policy_mode: string;
  created_at: string;
}

export function OrganizationsPage() {
  const { user } = useAuth();
  const qc = useQueryClient();

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [policyMode, setPolicyMode] = useState("monitor_only");
  const [error, setError] = useState<string | null>(null);

  const orgsQuery = useQuery({
    queryKey: ["organizations"],
    queryFn: () => apiFetch<OrganizationRow[]>("/organizations"),
  });

  const createOrg = useMutation({
    mutationFn: () =>
      apiFetch<OrganizationRow>("/organizations", {
        method: "POST",
        body: JSON.stringify({
          name,
          slug,
          response_policy_mode: policyMode,
        }),
      }),
    onSuccess: () => {
      setName("");
      setSlug("");
      setError(null);
      void qc.invalidateQueries({ queryKey: ["organizations"] });
    },
    onError: (err) => {
      setError(err instanceof ApiError ? err.message : "Failed to create organization");
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    createOrg.mutate();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Multi-Tenant Organizations</h1>
        <p className="text-xs text-slate-400">
          Tenant isolation boundaries, endpoint quotas, retention windows, and response policy modes.
        </p>
      </div>

      {user?.role === "super_admin" && (
        <Card>
          <CardHeader
            title="Create Tenant Organization"
            subtitle="Super administrator multi-tenant provisioning"
            action={<Building2 className="h-4 w-4 text-sky-400" />}
          />
          <CardContent>
            {error && (
              <div className="mb-3 rounded-lg border border-red-500/40 bg-red-950/50 px-3 py-2 text-xs text-red-300">
                {error}
              </div>
            )}
            <form onSubmit={handleSubmit} className="grid gap-3 md:grid-cols-4">
              <Input
                required
                placeholder="Organization Name"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <Input
                required
                pattern="[a-z0-9-]+"
                placeholder="tenant-slug"
                value={slug}
                onChange={(e) => setSlug(e.target.value.toLowerCase())}
              />
              <Select value={policyMode} onChange={(e) => setPolicyMode(e.target.value)}>
                <option value="monitor_only">Monitor Only (Default)</option>
                <option value="approval_required">Approval Required</option>
                <option value="policy_authorized">Policy-Authorized Automation</option>
              </Select>
              <Button type="submit" disabled={createOrg.isPending}>
                {createOrg.isPending ? "Creating..." : "Create Tenant"}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader title="Organizations" subtitle="Enforced tenant scope" />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Organization</th>
                <th className="px-4 py-3 font-medium">Slug</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Response Mode</th>
                <th className="px-4 py-3 font-medium">Max Endpoints</th>
                <th className="px-4 py-3 font-medium">Retention</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(orgsQuery.data ?? []).map((org) => (
                <tr key={org.id} className="hover:bg-soc-panel/30">
                  <td className="px-4 py-3 font-medium text-slate-200">{org.name}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{org.slug}</td>
                  <td className="px-4 py-3">
                    <Badge tone={org.is_active ? "ok" : "critical"}>
                      {org.is_active ? "Active" : "Disabled"}
                    </Badge>
                  </td>
                  <td className="px-4 py-3">
                    <Badge tone="info">{org.response_policy_mode}</Badge>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{org.max_endpoints}</td>
                  <td className="px-4 py-3 text-slate-300">{org.retention_days} days</td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
