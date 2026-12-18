import { QueryClientProvider } from "@tanstack/react-query";
import { lazy, type ComponentType } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { queryClient } from "@/lib/queryClient";

/** Route-level code splitting: Cytoscape/Recharts load only with the pages that use them. */
function page<K extends string>(loader: () => Promise<Record<K, ComponentType>>, name: K) {
  return lazy(() => loader().then((m) => ({ default: m[name] })));
}

const OverviewPage = page(() => import("@/pages/OverviewPage"), "OverviewPage");
const GuidedDemoPage = page(() => import("@/pages/GuidedDemoPage"), "GuidedDemoPage");
const AssetsPage = page(() => import("@/pages/AssetsPage"), "AssetsPage");
const ForensicsPage = page(() => import("@/pages/ForensicsPage"), "ForensicsPage");
const FindingsPage = page(() => import("@/pages/FindingsPage"), "FindingsPage");
const QuantumPage = page(() => import("@/pages/QuantumPage"), "QuantumPage");
const GraphPage = page(() => import("@/pages/GraphPage"), "GraphPage");
const KeysPage = page(() => import("@/pages/KeysPage"), "KeysPage");
const PoliciesPage = page(() => import("@/pages/PoliciesPage"), "PoliciesPage");
const AgentsPage = page(() => import("@/pages/AgentsPage"), "AgentsPage");
const RemediationPage = page(() => import("@/pages/RemediationPage"), "RemediationPage");
const MailPage = page(() => import("@/pages/MailPage"), "MailPage");
const ReportsPage = page(() => import("@/pages/ReportsPage"), "ReportsPage");
const AdminPage = page(() => import("@/pages/AdminPage"), "AdminPage");
const MlPage = page(() => import("@/pages/MlPage"), "MlPage");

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
        <Route path="/demo" element={<GuidedDemoPage />} />
        <Route path="/assets" element={<AssetsPage />} />
        <Route path="/forensics" element={<ForensicsPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/quantum" element={<QuantumPage />} />
        <Route path="/graph" element={<GraphPage />} />
        <Route path="/keys" element={<KeysPage />} />
        <Route path="/policies" element={<PoliciesPage />} />
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/remediation" element={<RemediationPage />} />
        <Route path="/mail" element={<MailPage />} />
        <Route path="/ml" element={<MlPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/admin" element={<AdminPage />} />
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
