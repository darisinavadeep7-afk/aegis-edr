import {
  Activity,
  AlertTriangle,
  Bot,
  Building2,
  Crosshair,
  FileBarChart2,
  Flame,
  FolderLock,
  Globe,
  HardDrive,
  Laptop,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Plug,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
} from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { Badge, Button } from "@/components/ui/primitives";
import { useAuth } from "@/lib/auth-context";
import { cn } from "@/lib/utils";

interface NavItem {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  live: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { label: "Overview", to: "/", icon: LayoutDashboard, live: true },
  { label: "Endpoints", to: "/endpoints", icon: Laptop, live: true },
  { label: "Endpoint Details", to: "/endpoint-details", icon: HardDrive, live: true },
  { label: "Security Events", to: "/events", icon: Activity, live: true },
  { label: "Threat Detections", to: "/detections", icon: Radar, live: true },
  { label: "Alerts", to: "/alerts", icon: AlertTriangle, live: true },
  { label: "Incidents", to: "/incidents", icon: Flame, live: true },
  { label: "Threat Hunting", to: "/hunting", icon: Crosshair, live: true },
  { label: "AI Security Assistant", to: "/ai-assistant", icon: Bot, live: true },
  { label: "Malware Analysis", to: "/malware", icon: ShieldAlert, live: true },
  { label: "Ransomware Protection", to: "/ransomware", icon: FolderLock, live: true },
  { label: "Network Security", to: "/network", icon: Network, live: true },
  { label: "Threat Intelligence", to: "/threat-intel", icon: Globe, live: true },
  { label: "MITRE ATT&CK", to: "/mitre", icon: ShieldCheck, live: true },
  { label: "Response Center", to: "/response", icon: ShieldAlert, live: true },
  { label: "Reports", to: "/reports", icon: FileBarChart2, live: true },
  { label: "User Management", to: "/users", icon: Users, live: true },
  { label: "Organizations", to: "/organizations", icon: Building2, live: true },
  { label: "Integrations", to: "/integrations", icon: Plug, live: true },
  { label: "Settings", to: "/settings", icon: Settings, live: true },
];

export function SocLayout() {
  const { user, logout } = useAuth();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <div className="flex min-h-screen bg-soc-bg text-slate-100">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-soc-border bg-soc-surface transition-transform lg:static lg:translate-x-0",
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-soc-border px-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/20 text-sky-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wider text-slate-100">AEGISEDR</div>
              <div className="text-[10px] uppercase tracking-widest text-sky-400">
                Enterprise SOC
              </div>
            </div>
          </div>
          <button
            className="text-slate-400 lg:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  cn(
                    "flex items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors",
                    isActive
                      ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                      : "text-slate-400 hover:bg-soc-panel hover:text-slate-200"
                  )
                }
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {!item.live && (
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[9px] uppercase text-slate-400">
                    Next
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-soc-border p-3 text-xs">
          <div className="mb-2 truncate font-medium text-slate-200">{user?.full_name}</div>
          <div className="mb-2 flex items-center justify-between gap-2">
            <Badge tone="info">{user?.role}</Badge>
            <span className="truncate text-[11px] text-slate-400">
              {user?.organization_name}
            </span>
          </div>
          <Button variant="secondary" size="sm" className="w-full" onClick={() => void logout()}>
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </Button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="flex h-16 items-center justify-between border-b border-soc-border bg-soc-surface/70 px-4 lg:px-6">
          <div className="flex items-center gap-3">
            <button
              className="rounded-lg border border-soc-border p-2 text-slate-300 lg:hidden"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div>
              <span className="text-xs uppercase tracking-wider text-slate-400">Tenant:</span>{" "}
              <span className="text-sm font-semibold text-slate-100">
                {user?.organization_name}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <Badge tone={user?.mfa_enabled ? "ok" : "medium"}>
              {user?.mfa_enabled ? "MFA Active" : "MFA Not Enrolled"}
            </Badge>
            <span className="hidden text-xs text-slate-400 sm:inline">{user?.email}</span>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
