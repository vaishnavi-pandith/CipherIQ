import {
  Activity,
  Bot,
  FileSearch,
  FileText,
  KeyRound,
  LayoutDashboard,
  Lock,
  Mail,
  Network,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from "lucide-react";
import { Suspense, useEffect } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { AuthStatus } from "@/components/AuthStatus";
import {
  DEMO_ROLES,
  DEMO_TENANTS,
  type DemoRole,
  type DemoTenant,
  useAuthStore,
} from "@/stores/authStore";

const NAV_ITEMS = [
  { to: "/overview", label: "Overview", Icon: LayoutDashboard },
  { to: "/assets", label: "Assets", Icon: Server },
  { to: "/forensics", label: "Forensics", Icon: FileSearch },
  { to: "/findings", label: "Findings", Icon: ShieldAlert },
  { to: "/quantum", label: "Quantum Posture", Icon: Lock },
  { to: "/graph", label: "GraphRAG", Icon: Network },
  { to: "/agents", label: "Agents", Icon: Bot },
  { to: "/remediation", label: "Remediation", Icon: ShieldCheck },
  { to: "/mail", label: "Secure Mail", Icon: Mail },
  { to: "/keys", label: "Keys", Icon: KeyRound },
  { to: "/policies", label: "Policies", Icon: Sliders },
  { to: "/reports", label: "Reports", Icon: FileText },
  { to: "/admin", label: "Admin", Icon: Activity },
];

export function Layout() {
  const { tenant, role, useMocks, setTenant, setRole, ensureToken } = useAuthStore();

  useEffect(() => {
    void ensureToken();
  }, [ensureToken]);

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-cyan-600 focus:px-3 focus:py-2 focus:text-white"
      >
        Skip to main content
      </a>
      <aside className="w-60 shrink-0 border-r border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-6 flex items-center gap-2 px-2">
          <ShieldCheck className="h-6 w-6 text-cyan-400" aria-hidden="true" />
          <div>
            <div className="text-sm font-semibold tracking-wide text-white">
              CipherIQ
            </div>
            <div className="text-xs text-slate-400">PQC Email Security</div>
          </div>
        </div>
        <nav aria-label="Primary navigation" className="space-y-1">
          {NAV_ITEMS.map(({ to, label, Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition focus:outline-none focus:ring-2 focus:ring-cyan-400 ${
                  isActive
                    ? "bg-cyan-950/70 font-medium text-cyan-200 border border-cyan-800/60"
                    : "text-slate-300 hover:bg-slate-800/70 hover:text-white"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="flex flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 bg-slate-900/50 px-6 py-3">
          <div className="flex items-center gap-3">
            <span
              className={`rounded border px-2 py-0.5 text-xs font-semibold uppercase tracking-wider ${
                useMocks
                  ? "border-amber-700/70 bg-amber-950/60 text-amber-300"
                  : "border-emerald-700/70 bg-emerald-950/60 text-emerald-300"
              }`}
            >
              {useMocks ? "MOCK MODE" : "LIVE MODE"}
            </span>
            <span className="text-xs text-slate-400">
              Local endpoint mail bridge only; central API never sees plaintext or private keys.
            </span>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <AuthStatus />
            <label className="flex items-center gap-1.5 text-slate-300">
              <span>Tenant</span>
              <select
                aria-label="Tenant selector"
                value={tenant}
                onChange={(e) => setTenant(e.target.value as DemoTenant)}
                className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
              >
                {DEMO_TENANTS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-1.5 text-slate-300">
              <span>Role</span>
              <select
                aria-label="RBAC role selector"
                value={role}
                onChange={(e) => setRole(e.target.value as DemoRole)}
                className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
              >
                {DEMO_ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="flex-1 p-6 focus:outline-none">
          <Suspense
            fallback={
              <div role="status" aria-live="polite" className="text-sm text-slate-400">
                Loading page…
              </div>
            }
          >
            <Outlet />
          </Suspense>
        </main>
      </div>
    </div>
  );
}
