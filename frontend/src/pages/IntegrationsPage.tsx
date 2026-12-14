import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plug, Trash2 } from "lucide-react";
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

interface IntegrationRow {
  id: string;
  name: string;
  provider_type: string;
  is_enabled: boolean;
  api_url: string | null;
  has_api_key: boolean;
}

export function IntegrationsPage() {
  const { hasPermission } = useAuth();
  const qc = useQueryClient();

  const [name, setName] = useState("");
  const [providerType, setProviderType] = useState("hash_reputation");
  const [apiUrl, setApiUrl] = useState("");
  const [apiKey, setApiKey] = useState("");

  const listQuery = useQuery({
    queryKey: ["integrations"],
    queryFn: () => apiFetch<IntegrationRow[]>("/integrations"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch("/integrations", {
        method: "POST",
        body: JSON.stringify({
          name,
          provider_type: providerType,
          is_enabled: true,
          api_url: apiUrl || null,
          api_key: apiKey || null,
        }),
      }),
    onSuccess: () => {
      setName("");
      setApiUrl("");
      setApiKey("");
      void qc.invalidateQueries({ queryKey: ["integrations"] });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, is_enabled }: { id: string; is_enabled: boolean }) =>
      apiFetch(`/integrations/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["integrations"] }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/integrations/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["integrations"] }),
  });

  const canManage = hasPermission("org:update");

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">External Security Integrations</h1>
        <p className="text-xs text-slate-400">
          Configure authorized reputation APIs, STIX/TAXII feeds, and SIEM webhooks. Customer
          telemetry is never transmitted externally unless explicitly enabled here.
        </p>
      </div>

      {canManage && (
        <Card>
          <CardHeader title="Add Integration" action={<Plug className="h-4 w-4 text-sky-400" />} />
          <CardContent>
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                createMutation.mutate();
              }}
              className="grid gap-3 md:grid-cols-5"
            >
              <Input
                required
                placeholder="Integration Name"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <Select value={providerType} onChange={(e) => setProviderType(e.target.value)}>
                <option value="hash_reputation">Hash Reputation</option>
                <option value="ip_reputation">IP Reputation</option>
                <option value="stix_taxii">STIX/TAXII Feed</option>
                <option value="siem_webhook">SIEM Webhook</option>
                <option value="llm_assistant">LLM Assistant</option>
              </Select>
              <Input
                placeholder="https://api.example.com/..."
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
              />
              <Input
                type="password"
                placeholder="API Key (stored, never displayed)"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
              />
              <Button type="submit">Save Integration</Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader title="Configured Integrations" />
        <CardContent className="divide-y divide-soc-border p-0 text-xs">
          {(listQuery.data ?? []).length === 0 ? (
            <div className="p-5 text-slate-400">No external integrations configured.</div>
          ) : (
            listQuery.data?.map((item) => (
              <div key={item.id} className="flex items-center justify-between px-5 py-3">
                <div>
                  <div className="font-medium text-slate-200">{item.name}</div>
                  <div className="font-mono text-slate-400">
                    {item.provider_type} · {item.api_url ?? "No URL"} · Key:{" "}
                    {item.has_api_key ? "Configured (masked)" : "None"}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone={item.is_enabled ? "ok" : "neutral"}>
                    {item.is_enabled ? "Enabled" : "Disabled"}
                  </Badge>
                  {canManage && (
                    <>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() =>
                          toggleMutation.mutate({ id: item.id, is_enabled: !item.is_enabled })
                        }
                      >
                        {item.is_enabled ? "Disable" : "Enable"}
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() => deleteMutation.mutate(item.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </>
                  )}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
