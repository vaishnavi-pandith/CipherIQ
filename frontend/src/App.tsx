import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { PlaceholderPage } from "@/pages/PlaceholderPage";

const queryClient = new QueryClient();

const PAGE_ROUTES = [
  {
    path: "/overview",
    title: "Security Overview",
    description: "Asset inventory, open findings, quantum readiness coverage, and recent agent runs.",
  },
  {
    path: "/assets",
    title: "Assets",
    description: "Mail servers, endpoints, dependencies, and authorized scan scopes.",
  },
  {
    path: "/forensics",
    title: "Packet & TLS Forensics",
    description: "PCAP ingestion, deterministic protocol/TLS observations, and explicit unknown fields.",
  },
  {
    path: "/findings",
    title: "Findings",
    description: "Rule-backed cryptographic findings with evidence locators and recommendations.",
  },
  {
    path: "/quantum",
    title: "Quantum Posture",
    description: "5-dimension readiness scores, HNDL exposure horizon, and phased migration roadmap.",
  },
  {
    path: "/graph",
    title: "GraphRAG Explorer",
    description: "Bounded Neo4j dependency paths and cited NIST/RFC/CVE evidence.",
  },
  {
    path: "/agents",
    title: "Agent Orchestration",
    description: "Live 6-agent LangGraph execution graph and redacted tool call stream.",
  },
  {
    path: "/remediation",
    title: "Remediation & Approvals",
    description: "Exact plan_hash inspection, human approval/denial gate, and before/after verification.",
  },
  {
    path: "/mail",
    title: "Secure Mail Bridge",
    description: "Local endpoint compose and inbox integration (127.0.0.1:8101/8102); never central plaintext.",
  },
  {
    path: "/keys",
    title: "Key Directory",
    description: "Public hybrid PQC bundles, fingerprints, rotation epochs, and revocation state.",
  },
  {
    path: "/policies",
    title: "Policies",
    description: "Deny-wins security policies, versioning, and endpoint snapshot enforcement.",
  },
  {
    path: "/reports",
    title: "Forensic Reports",
    description: "Immutable assessment snapshots exported as JSON, HTML, and WeasyPrint PDF.",
  },
  {
    path: "/admin",
    title: "Administration & Audit",
    description: "Authorized scopes, system readiness, and append-only audit logs.",
  },
];

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/" element={<Navigate to="/overview" replace />} />
            {PAGE_ROUTES.map((item) => (
              <Route
                key={item.path}
                path={item.path}
                element={
                  <PlaceholderPage
                    title={item.title}
                    route={item.path}
                    description={item.description}
                  />
                }
              />
            ))}
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
