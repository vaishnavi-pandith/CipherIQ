import { QueryClientProvider } from "@tanstack/react-query";
import { lazy, type ComponentType } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { queryClient } from "@/lib/queryClient";
import { PlaceholderPage } from "@/pages/PlaceholderPage";

/** Route-level code splitting: Cytoscape/Recharts load only with the pages that use them. */
function page<K extends string>(loader: () => Promise<Record<K, ComponentType>>, name: K) {
  return lazy(() => loader().then((m) => ({ default: m[name] })));
}

const OverviewPage = page(() => import("@/pages/OverviewPage"), "OverviewPage");
const AssetsPage = page(() => import("@/pages/AssetsPage"), "AssetsPage");
const ForensicsPage = page(() => import("@/pages/ForensicsPage"), "ForensicsPage");
const FindingsPage = page(() => import("@/pages/FindingsPage"), "FindingsPage");
const QuantumPage = page(() => import("@/pages/QuantumPage"), "QuantumPage");
const GraphPage = page(() => import("@/pages/GraphPage"), "GraphPage");
const KeysPage = page(() => import("@/pages/KeysPage"), "KeysPage");
const PoliciesPage = page(() => import("@/pages/PoliciesPage"), "PoliciesPage");

/** Pages delivered in later sprints (team-execution-plan.md). */
const LATER_PAGES = [
  { path: "/agents", title: "Agent Orchestration", sprint: "Sprint 2", description: "Live 6-agent LangGraph execution graph and redacted tool call stream." },
  { path: "/remediation", title: "Remediation & Approvals", sprint: "Sprint 2", description: "Exact plan_hash inspection, human approval/denial gate, and before/after verification." },
  { path: "/mail", title: "Secure Mail Bridge", sprint: "Sprint 2", description: "Local endpoint compose and inbox integration (127.0.0.1:8101/8102); never central plaintext." },
  { path: "/reports", title: "Forensic Reports", sprint: "Sprint 3", description: "Immutable assessment snapshots exported as JSON, HTML, and WeasyPrint PDF." },
  { path: "/admin", title: "Administration & Audit", sprint: "Sprint 3", description: "Authorized scopes, system readiness, and append-only audit logs." },
];

function NotFound() {
  return (
    <section className="space-y-3">
      <h1 className="text-2xl font-semibold text-white">Page not found</h1>
      <Link to="/overview" className="text-cyan-300 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400">
        Go to the overview
      </Link>
    </section>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<Navigate to="/overview" replace />} />
        <Route path="/overview" element={<OverviewPage />} />
        <Route path="/assets" element={<AssetsPage />} />
        <Route path="/forensics" element={<ForensicsPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/quantum" element={<QuantumPage />} />
        <Route path="/graph" element={<GraphPage />} />
        <Route path="/keys" element={<KeysPage />} />
        <Route path="/policies" element={<PoliciesPage />} />
        {LATER_PAGES.map((p) => (
          <Route key={p.path} path={p.path} element={<PlaceholderPage title={p.title} route={p.path} description={`${p.description} (${p.sprint})`} />} />
        ))}
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
