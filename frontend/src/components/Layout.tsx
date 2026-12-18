import {
  Activity,
  Bot,
  Brain,
  Compass,
  FileSearch,
  FileText,
  KeyRound,
  LayoutDashboard,
  Lock,
  type LucideIcon,
  Mail,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from "lucide-react";
import { Suspense, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { AuthStatus } from "@/components/AuthStatus";
import {
  DEMO_ROLES,
  DEMO_TENANTS,
  type DemoRole,
  type DemoTenant,
  useAuthStore,
} from "@/stores/authStore";

const SIDEBAR_STORAGE_KEY = "cipheriq.sidebarCollapsed";

interface NavItem {
  to: string;
  label: string;
  Icon: LucideIcon;
  description?: string;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const SIDEBAR_GROUPS: NavGroup[] = [
  {
    label: "Start",
    items: [
      { to: "/demo", label: "Guided Demo", Icon: Compass },
      { to: "/overview", label: "Overview", Icon: LayoutDashboard },
    ],
  },
  {
    label: "Observe & Risk",
    items: [
      { to: "/forensics", label: "Forensics", Icon: FileSearch },
      { to: "/findings", label: "Findings", Icon: ShieldAlert },
      { to: "/quantum", label: "Quantum Posture", Icon: Lock },
    ],
  },
  {
    label: "Investigate & Protect",
    items: [
      { to: "/graph", label: "GraphRAG", Icon: Network },
      { to: "/agents", label: "Agents", Icon: Bot },
      { to: "/remediation", label: "Remediation", Icon: ShieldCheck },
      { to: "/mail", label: "Secure Mail", Icon: Mail },
    ],
  },
];

const SETTINGS_GROUPS: NavGroup[] = [
  {
    label: "Inventory & Analytics",
    items: [
      {
        to: "/assets",
        label: "Assets",
        Icon: Server,
        description: "Discovered mail servers & endpoints",
      },
      {
        to: "/ml",
        label: "Anomaly ML",
        Icon: Brain,
        description: "Secondary traffic anomaly analyzer",
      },
    ],
  },
  {
    label: "Configuration & Governance",
    items: [
      {
        to: "/keys",
        label: "Keys",
        Icon: KeyRound,
        description: "PQC identity & key registry",
      },
      {
        to: "/policies",
        label: "Policies",
        Icon: Sliders,
        description: "Crypto & fallback enforcement rules",
      },
      {
        to: "/reports",
        label: "Reports",
        Icon: FileText,
        description: "Executive & compliance exports",
      },
      {
        to: "/admin",
        label: "Admin",
        Icon: Activity,
        description: "System health & audit log",
      },
    ],
  },
];

function readInitialCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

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
  const location = useLocation();
  const [collapsed, setCollapsed] = useState<boolean>(readInitialCollapsed);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const settingsRef = useRef<HTMLDivElement>(null);

  const isSettingsRoute = SETTINGS_GROUPS.some((group) =>
    group.items.some(
      (item) => location.pathname === item.to || location.pathname.startsWith(`${item.to}/`),
    ),
  );

  useEffect(() => {
    void ensureToken();
  }, [ensureToken]);

  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(collapsed));
    } catch {
      // Ignore storage errors in restricted environments.
    }
  }, [collapsed]);

  useEffect(() => {
    setSettingsOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!settingsOpen) return;

    function handleMouseDown(event: MouseEvent) {
      if (settingsRef.current && !settingsRef.current.contains(event.target as Node)) {
        setSettingsOpen(false);
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setSettingsOpen(false);
      }
    }

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [settingsOpen]);

  return (
    <div className="flex min-h-screen bg-[#F5F8FF] text-[#0B1A33]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-full focus:bg-[#0A66FF] focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white focus:shadow-lg"
      >
        Skip to main content
      </a>

      <aside
        aria-label="Workspace sidebar"
        className={`sticky top-0 z-30 flex h-screen shrink-0 flex-col border-r border-[#E2EBF8] bg-white transition-[width] duration-200 ${
          collapsed ? "w-[72px] px-2.5 py-5" : "w-64 px-3.5 py-5"
        }`}
      >
        {collapsed ? (
          <div className="mb-5 flex flex-col items-center gap-3">
            <BrandMark />
            <button
              type="button"
              onClick={() => setCollapsed(false)}
              aria-label="Expand sidebar"
              title="Expand sidebar"
              aria-expanded={false}
              className="flex h-8 w-8 items-center justify-center rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] text-[#475569] transition hover:border-[#0A66FF]/40 hover:bg-[#EEF4FF] hover:text-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]"
            >
              <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        ) : (
          <div className="mb-5 flex items-center justify-between gap-2 px-1.5">
            <div className="flex min-w-0 items-center gap-3">
              <BrandMark />
              <div className="min-w-0">
                <div className="truncate text-base font-bold tracking-tight text-[#0B1A33]">
                  CipherIQ
                </div>
                <div className="truncate text-xs font-medium text-[#64748B]">
                  PQC Email Security
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setCollapsed(true)}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              aria-expanded={true}
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] text-[#475569] transition hover:border-[#0A66FF]/40 hover:bg-[#EEF4FF] hover:text-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]"
            >
              <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        <nav aria-label="Primary navigation" className="flex-1">
          {SIDEBAR_GROUPS.map((group, groupIndex) => (
            <div key={group.label} className={groupIndex === 0 ? "" : collapsed ? "mt-2.5" : "mt-4"}>
              {collapsed ? (
                groupIndex > 0 && (
                  <div role="separator" className="mx-2 mb-2.5 border-t border-[#E2EBF8]" />
                )
              ) : (
                <div className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                  {group.label}
                </div>
              )}
              <div className="space-y-1">
                {group.items.map(({ to, label, Icon }) => (
                  <NavLink
                    key={to}
                    to={to}
                    title={collapsed ? label : undefined}
                    className={({ isActive }) =>
                      collapsed
                        ? `group relative mx-auto flex h-10 w-10 items-center justify-center rounded-xl transition focus:outline-none focus:ring-2 focus:ring-[#0A66FF] ${
                            isActive
                              ? "bg-[#0A66FF] text-white shadow-sm shadow-[#0A66FF]/25"
                              : "text-[#334155] hover:bg-[#EEF4FF] hover:text-[#0A66FF]"
                          }`
                        : `flex items-center gap-2.5 rounded-xl px-3 py-2 text-sm font-medium transition focus:outline-none focus:ring-2 focus:ring-[#0A66FF] ${
                            isActive
                              ? "bg-[#0A66FF] text-white shadow-sm shadow-[#0A66FF]/25"
                              : "text-[#334155] hover:bg-[#EEF4FF] hover:text-[#0A66FF]"
                          }`
                    }
                  >
                    {collapsed ? (
                      <>
                        <Icon className="h-[18px] w-[18px] shrink-0" aria-hidden="true" />
                        <span className="sr-only">{label}</span>
                        <span
                          aria-hidden="true"
                          className="pointer-events-none absolute left-full top-1/2 z-40 ml-3 -translate-y-1/2 whitespace-nowrap rounded-lg bg-[#0B1A33] px-2.5 py-1.5 text-xs font-medium text-white opacity-0 shadow-lg transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100"
                        >
                          {label}
                        </span>
                      </>
                    ) : (
                      <>
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span className="truncate">{label}</span>
                      </>
                    )}
                  </NavLink>
                ))}
              </div>
            </div>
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

            <div ref={settingsRef} className="relative">
              <button
                type="button"
                onClick={() => setSettingsOpen((prev) => !prev)}
                aria-label="Settings and tools"
                aria-expanded={settingsOpen}
                aria-controls="settings-menu-panel"
                title="Settings & tools"
                className={`relative flex h-8 w-8 items-center justify-center rounded-full border transition focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/40 ${
                  settingsOpen || isSettingsRoute
                    ? "border-[#0A66FF] bg-[#EEF4FF] text-[#0A66FF]"
                    : "border-[#CBD8EC] bg-[#F8FAFF] text-[#475569] hover:border-[#0A66FF]/50 hover:bg-[#EEF4FF] hover:text-[#0A66FF]"
                }`}
              >
                <Settings className="h-4 w-4" aria-hidden="true" />
                {isSettingsRoute && (
                  <span
                    aria-hidden="true"
                    className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-[#0A66FF] ring-2 ring-white"
                  />
                )}
              </button>

              {settingsOpen && (
                <div
                  id="settings-menu-panel"
                  className="absolute right-0 top-full z-40 mt-2 w-72 rounded-2xl border border-[#DCE6F5] bg-white p-2 shadow-xl shadow-[#0B1A33]/10"
                >
                  <nav aria-label="Settings and tools">
                    {SETTINGS_GROUPS.map((group, groupIndex) => (
                      <div key={group.label} className={groupIndex === 0 ? "" : "mt-2 border-t border-[#E2EBF8] pt-2"}>
                        <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                          {group.label}
                        </div>
                        <div className="space-y-0.5">
                          {group.items.map(({ to, label, Icon, description }) => (
                            <NavLink
                              key={to}
                              to={to}
                              onClick={() => setSettingsOpen(false)}
                              className={({ isActive }) =>
                                `flex items-start gap-2.5 rounded-xl px-2.5 py-2 transition focus:outline-none focus:ring-2 focus:ring-[#0A66FF] ${
                                  isActive
                                    ? "bg-[#EEF4FF] text-[#0A66FF]"
                                    : "text-[#0B1A33] hover:bg-[#F5F8FF]"
                                }`
                              }
                            >
                              {({ isActive }) => (
                                <>
                                  <span
                                    className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${
                                      isActive
                                        ? "bg-[#0A66FF] text-white"
                                        : "bg-[#EEF4FF] text-[#0A66FF]"
                                    }`}
                                  >
                                    <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                                  </span>
                                  <span className="min-w-0">
                                    <span className="block text-xs font-semibold leading-tight">
                                      {label}
                                    </span>
                                    {description && (
                                      <span className="mt-0.5 block text-[11px] leading-snug text-[#64748B]">
                                        {description}
                                      </span>
                                    )}
                                  </span>
                                </>
                              )}
                            </NavLink>
                          ))}
                        </div>
                      </div>
                    ))}
                  </nav>
                </div>
              )}
            </div>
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
