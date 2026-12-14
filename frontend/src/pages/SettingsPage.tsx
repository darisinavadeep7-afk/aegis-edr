import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, ShieldCheck, Trash2 } from "lucide-react";
import { FormEvent, useState } from "react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  Input,
} from "@/components/ui/primitives";
import { ApiError, apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { formatTimestamp } from "@/lib/utils";

interface SessionRow {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  is_current: boolean;
}

interface APIKeyRow {
  id: string;
  name: string;
  key_prefix: string;
  scope: string;
  is_active: boolean;
  expires_at: string | null;
  created_at: string;
}

interface APIKeyCreated extends APIKeyRow {
  raw_key: string;
}

export function SettingsPage() {
  const { user, hasPermission, refreshProfile } = useAuth();
  const qc = useQueryClient();

  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaMessage, setMfaMessage] = useState<string | null>(null);

  const [keyName, setKeyName] = useState("");
  const [createdKey, setCreatedKey] = useState<string | null>(null);

  const sessionsQuery = useQuery({
    queryKey: ["sessions"],
    queryFn: () => apiFetch<SessionRow[]>("/auth/sessions"),
  });

  const canManageKeys = hasPermission("apikeys:manage");
  const apiKeysQuery = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => apiFetch<APIKeyRow[]>("/api-keys"),
    enabled: canManageKeys,
  });

  const setupMfaMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ secret: string; provisioning_uri: string }>("/auth/mfa/setup", {
        method: "POST",
      }),
    onSuccess: (data) => {
      setMfaSecret(data.secret);
      setMfaUri(data.provisioning_uri);
      setMfaMessage(null);
    },
  });

  const verifyMfaMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ message: string }>("/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify({ code: mfaCode }),
      }),
    onSuccess: async (data) => {
      setMfaMessage(data.message);
      setMfaSecret(null);
      setMfaUri(null);
      setMfaCode("");
      await refreshProfile();
    },
    onError: (err) => {
      setMfaMessage(err instanceof ApiError ? err.message : "MFA verification failed");
    },
  });

  const revokeSessionMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/auth/sessions/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["sessions"] }),
  });

  const createKeyMutation = useMutation({
    mutationFn: () =>
      apiFetch<APIKeyCreated>("/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: keyName, scope: "agent_enrollment" }),
      }),
    onSuccess: (data) => {
      setCreatedKey(data.raw_key);
      setKeyName("");
      void qc.invalidateQueries({ queryKey: ["api-keys"] });
    },
  });

  const revokeKeyMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/api-keys/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["api-keys"] }),
  });

  const handleVerifyMfa = (e: FormEvent) => {
    e.preventDefault();
    verifyMfaMutation.mutate();
  };

  const handleCreateKey = (e: FormEvent) => {
    e.preventDefault();
    createKeyMutation.mutate();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Security &amp; Account Settings</h1>
        <p className="text-xs text-slate-400">
          Multi-factor authentication, active JWT sessions, and agent enrollment API keys.
        </p>
      </div>

      {/* MFA Enrollment */}
      <Card>
        <CardHeader
          title="Multi-Factor Authentication (TOTP)"
          subtitle="Protect privileged SOC accounts with an authenticator app"
          action={<ShieldCheck className="h-4 w-4 text-sky-400" />}
        />
        <CardContent className="space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <span>
              Status:{" "}
              <Badge tone={user?.mfa_enabled ? "ok" : "medium"}>
                {user?.mfa_enabled ? "MFA Enabled" : "Not Enrolled"}
              </Badge>
            </span>
            {!user?.mfa_enabled && !mfaSecret && (
              <Button size="sm" onClick={() => setupMfaMutation.mutate()}>
                Begin MFA Enrollment
              </Button>
            )}
          </div>
          {mfaMessage && <div className="text-sky-300">{mfaMessage}</div>}
          {mfaSecret && (
            <form onSubmit={handleVerifyMfa} className="space-y-3 rounded-lg border border-soc-border bg-soc-bg p-4">
              <div>
                <div className="font-medium text-slate-300">Authenticator Secret Key:</div>
                <div className="mt-1 font-mono text-sm text-sky-300">{mfaSecret}</div>
              </div>
              <div className="break-all text-[11px] text-slate-400">URI: {mfaUri}</div>
              <div className="flex gap-2">
                <Input
                  required
                  maxLength={6}
                  placeholder="Enter 6-digit code"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                />
                <Button type="submit">Verify &amp; Activate</Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>

      {/* API Keys */}
      {canManageKeys && (
        <Card>
          <CardHeader
            title="Agent Enrollment API Keys"
            subtitle="Generate tenant-scoped enrollment keys for endpoint agents"
            action={<KeyRound className="h-4 w-4 text-sky-400" />}
          />
          <CardContent className="space-y-4">
            <form onSubmit={handleCreateKey} className="flex gap-3">
              <Input
                required
                placeholder="Key label (e.g. prod-linux-fleet)"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
              />
              <Button type="submit" disabled={createKeyMutation.isPending}>
                Issue Key
              </Button>
            </form>
            {createdKey && (
              <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-3 text-xs">
                <div className="font-semibold text-emerald-300">
                  Copy this API key now — it will not be shown again:
                </div>
                <div className="mt-1 break-all font-mono text-slate-100">{createdKey}</div>
              </div>
            )}
            <div className="divide-y divide-soc-border text-xs">
              {(apiKeysQuery.data ?? []).map((k) => (
                <div key={k.id} className="flex items-center justify-between py-2.5">
                  <div>
                    <div className="font-medium text-slate-200">{k.name}</div>
                    <div className="font-mono text-slate-400">
                      {k.key_prefix}... · {k.scope}
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <Badge tone={k.is_active ? "ok" : "critical"}>
                      {k.is_active ? "Active" : "Revoked"}
                    </Badge>
                    {k.is_active && (
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() => revokeKeyMutation.mutate(k.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Active Sessions */}
      <Card>
        <CardHeader title="Active Sessions" subtitle="Rotating refresh-token sessions" />
        <CardContent className="divide-y divide-soc-border p-0 text-xs">
          {(sessionsQuery.data ?? []).map((s) => (
            <div key={s.id} className="flex items-center justify-between px-5 py-3">
              <div>
                <div className="font-medium text-slate-200">
                  {s.ip_address ?? "Unknown IP"}{" "}
                  {s.is_current && <Badge tone="info">Current Session</Badge>}
                </div>
                <div className="max-w-lg truncate text-slate-400">{s.user_agent ?? "API client"}</div>
                <div className="text-slate-500">Expires: {formatTimestamp(s.expires_at)}</div>
              </div>
              {!s.is_current && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => revokeSessionMutation.mutate(s.id)}
                >
                  Revoke
                </Button>
              )}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
