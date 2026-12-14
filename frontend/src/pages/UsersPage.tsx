import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { UserPlus } from "lucide-react";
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
import { formatTimestamp } from "@/lib/utils";

interface UserRow {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  mfa_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

const ROLES = [
  "org_admin",
  "soc_analyst",
  "security_investigator",
  "read_only_auditor",
  "super_admin",
];

export function UsersPage() {
  const { user: currentUser, hasPermission } = useAuth();
  const qc = useQueryClient();

  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("soc_analyst");
  const [formError, setFormError] = useState<string | null>(null);

  const usersQuery = useQuery({
    queryKey: ["users"],
    queryFn: () => apiFetch<UserRow[]>("/users"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch<UserRow>("/users", {
        method: "POST",
        body: JSON.stringify({ email, full_name: fullName, password, role }),
      }),
    onSuccess: () => {
      setEmail("");
      setFullName("");
      setPassword("");
      setFormError(null);
      void qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : "Failed to create user");
    },
  });

  const toggleActiveMutation = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      apiFetch<UserRow>(`/users/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }),
  });

  const canWrite = hasPermission("users:write");

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    createMutation.mutate();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">User &amp; RBAC Management</h1>
        <p className="text-xs text-slate-400">
          Manage tenant users, security roles, MFA posture, and account status.
        </p>
      </div>

      {canWrite && (
        <Card>
          <CardHeader
            title="Provision New SOC User"
            subtitle="Users are strictly scoped to your tenant organization"
            action={<UserPlus className="h-4 w-4 text-sky-400" />}
          />
          <CardContent>
            {formError && (
              <div className="mb-3 rounded-lg border border-red-500/40 bg-red-950/50 px-3 py-2 text-xs text-red-300">
                {formError}
              </div>
            )}
            <form onSubmit={handleSubmit} className="grid gap-3 md:grid-cols-5">
              <Input
                type="email"
                required
                placeholder="Email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
              <Input
                required
                placeholder="Full Name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
              />
              <Input
                type="password"
                required
                minLength={12}
                placeholder="Strong Password (12+ chars)"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <Select value={role} onChange={(e) => setRole(e.target.value)}>
                {ROLES.filter((r) => currentUser?.role === "super_admin" || r !== "super_admin").map(
                  (r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  )
                )}
              </Select>
              <Button type="submit" disabled={createMutation.isPending}>
                {createMutation.isPending ? "Creating..." : "Create User"}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader title="Authorized Users" subtitle="Tenant-isolated directory" />
        <CardContent className="overflow-x-auto p-0">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border bg-soc-panel/60 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Name</th>
                <th className="px-4 py-3 font-medium">Email</th>
                <th className="px-4 py-3 font-medium">Role</th>
                <th className="px-4 py-3 font-medium">MFA</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Last Login</th>
                {canWrite && <th className="px-4 py-3 font-medium">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {(usersQuery.data ?? []).map((u) => (
                <tr key={u.id} className="hover:bg-soc-panel/30">
                  <td className="px-4 py-3 font-medium text-slate-200">{u.full_name}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{u.email}</td>
                  <td className="px-4 py-3">
                    <Badge tone="info">{u.role}</Badge>
                  </td>
                  <td className="px-4 py-3">
                    <Badge tone={u.mfa_enabled ? "ok" : "medium"}>
                      {u.mfa_enabled ? "Enabled" : "Off"}
                    </Badge>
                  </td>
                  <td className="px-4 py-3">
                    <Badge tone={u.is_active ? "ok" : "critical"}>
                      {u.is_active ? "Active" : "Disabled"}
                    </Badge>
                  </td>
                  <td className="px-4 py-3 text-slate-400">{formatTimestamp(u.last_login_at)}</td>
                  {canWrite && (
                    <td className="px-4 py-3">
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={u.id === currentUser?.id}
                        onClick={() =>
                          toggleActiveMutation.mutate({ id: u.id, is_active: !u.is_active })
                        }
                      >
                        {u.is_active ? "Disable" : "Enable"}
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
