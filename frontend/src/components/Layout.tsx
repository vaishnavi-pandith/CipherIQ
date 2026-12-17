import {
  Activity,
  Bot,
  Brain,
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
  { to: "/ml", label: "Anomaly ML", Icon: Brain },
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

function BrandMark() {
  return (
    <svg
      width="32"
      height="32"
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect x="4" y="4" width="22" height="22" rx="4" fill="#0A66FF" />
      <rect x="2" y="18" width="12" height="12" rx="2.5" fill="#0B1A33" />
      <rect x="20" y="2" width="10" height="10" rx="2" fill="#4CC9FF" />
    </svg>
  );
}

export function Layout() {
  const { tenant, role, useMocks, setTenant, setRole, ensureToken } = useAuthStore();

  useEffect(() => {
    void ensureToken();
  }, [ensureToken]);

  return (
    <div className="flex min-h-screen bg-[#F5F8FF] text-[#0B1A33]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-full focus:bg-[#0A66FF] focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white focus:shadow-lg"
      >
        Skip to main content
      </a>

      <aside className="w-64 shrink-0 border-r border-[#E2EBF8] bg-white px-4 py-5">
        <div className="mb-6 flex items-center gap-3 px-2">
          <BrandMark />
          <div>
            <div className="text-base font-bold tracking-tight text-[#0B1A33]">
              CipherIQ
            </div>
            <div className="text-xs font-medium text-[#64748B]">PQC Email Security</div>
          </div>
        </div>
        <nav aria-label="Primary navigation" className="space-y-1">
          {NAV_ITEMS.map(({ to, label, Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-xl px-3 py-2 text-sm font-medium transition focus:outline-none focus:ring-2 focus:ring-[#0A66FF] ${
                  isActive
                    ? "bg-[#0A66FF] text-white shadow-sm shadow-[#0A66FF]/25"
                    : "text-[#334155] hover:bg-[#EEF4FF] hover:text-[#0A66FF]"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-4 border-b border-[#E2EBF8] bg-white/90 px-6 py-3.5 backdrop-blur-md">
          <div className="flex flex-wrap items-center gap-3">
            <span
              className={`rounded-full border px-3 py-1 text-[11px] font-bold uppercase tracking-wider ${
                useMocks
                  ? "border-amber-200 bg-amber-50 text-amber-800"
                  : "border-emerald-200 bg-emerald-50 text-emerald-800"
              }`}
            >
              {useMocks ? "MOCK MODE" : "LIVE MODE"}
            </span>
            <span className="text-xs font-medium text-[#64748B]">
              Local endpoint mail bridge only; central API never sees plaintext or private keys.
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <AuthStatus />
            <label className="flex items-center gap-1.5 font-medium text-[#475569]">
              <span>Tenant</span>
              <select
                aria-label="Tenant selector"
                value={tenant}
                onChange={(e) => setTenant(e.target.value as DemoTenant)}
                className="rounded-full border border-[#CBD8EC] bg-[#F8FAFF] px-3 py-1.5 text-xs font-semibold text-[#0B1A33] transition focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              >
                {DEMO_TENANTS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-1.5 font-medium text-[#475569]">
              <span>Role</span>
              <select
                aria-label="RBAC role selector"
                value={role}
                onChange={(e) => setRole(e.target.value as DemoRole)}
                className="rounded-full border border-[#CBD8EC] bg-[#F8FAFF] px-3 py-1.5 text-xs font-semibold text-[#0B1A33] transition focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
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

        <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-[1440px] flex-1 p-6 lg:p-8 focus:outline-none">
          <Suspense
            fallback={
              <div role="status" aria-live="polite" className="text-sm font-medium text-[#64748B]">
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
