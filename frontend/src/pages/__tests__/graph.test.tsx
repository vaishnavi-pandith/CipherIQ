import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { GraphPage } from "@/pages/GraphPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

// Cytoscape needs a real canvas; the accessible tables are what we assert on in jsdom.
vi.mock("@/components/graph/CytoscapeGraph", () => ({
  CytoscapeGraph: ({ graph }: { graph: { nodes: unknown[] } }) => <div data-testid="cytoscape">{graph.nodes.length} nodes</div>,
}));

beforeAll(installTestMocks);
beforeEach(() => resetApp());

/** The asset picker becomes a select once the tenant's assets load. */
async function chooseAsset(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("option", { name: "mx1.lab.cipheriq.test" });
  await user.selectOptions(screen.getByLabelText("Asset"), "mx1.lab.cipheriq.test");
}

async function runAssetQuery(user: ReturnType<typeof userEvent.setup>) {
  await chooseAsset(user);
  await user.click(screen.getByRole("button", { name: "Run query" }));
  await screen.findByText("8 nodes");
}

describe("/graph", () => {
  it("runs an allowlisted template and renders nodes in the accessible table", async () => {
    const user = userEvent.setup();
    renderPage(<GraphPage />);
    await runAssetQuery(user);
    await user.click(screen.getByRole("tab", { name: "Nodes table" }));
    expect(screen.getByRole("button", { name: "Select NIST FIPS 203 (ML-KEM)" })).toBeInTheDocument();
    expect(screen.getByText(/Asset-\[:HANDLES\]->NetworkSession/)).toBeInTheDocument();
  });

  it("requires template params before running", async () => {
    renderPage(<GraphPage />);
    await screen.findByLabelText("Asset");
    expect(screen.getByRole("button", { name: "Run query" })).toBeDisabled();
  });

  it("expands a selected node by one hop and dedupes", async () => {
    const user = userEvent.setup();
    renderPage(<GraphPage />);
    await runAssetQuery(user);
    await user.click(screen.getByRole("tab", { name: "Nodes table" }));
    await user.click(screen.getByRole("button", { name: "Select X25519" }));
    await user.click(screen.getByRole("button", { name: /Expand 1 hop/ }));
    expect(await screen.findByText("Added 1 node(s).")).toBeInTheDocument(); // only RFC 7748 is new
    expect(screen.getByRole("button", { name: "Select RFC 7748 (X25519/X448)" })).toBeInTheDocument();
  });

  it("auto-runs a deep link from Findings", async () => {
    renderPage(<GraphPage />, {
      state: { templateId: "finding_evidence", params: { finding_id: "f1d10000-0000-4000-8000-000000000001" } },
    });
    expect(await screen.findByText("5 nodes")).toBeInTheDocument();
  });

  it("shows cited sources from knowledge search", async () => {
    renderPage(<GraphPage />);
    expect(await screen.findByText(/NIST FIPS 203: Module-Lattice-Based/)).toBeInTheDocument();
    expect(screen.getByText(/FIPS-203 · 1. Introduction/)).toBeInTheDocument();
  });

  it("shows RBAC denial for roles without graph access", async () => {
    resetApp("tenant-a", "viewer");
    const user = userEvent.setup();
    renderPage(<GraphPage />);
    await chooseAsset(user);
    await user.click(screen.getByRole("button", { name: "Run query" }));
    await waitFor(() => expect(screen.getByText(/Query failed \(POLICY_DENIED\)/)).toBeInTheDocument());
  });

  it("has no detectable accessibility violations", async () => {
    const user = userEvent.setup();
    const { container } = renderPage(<GraphPage />);
    await runAssetQuery(user);
    expect((await axe(container)).violations).toEqual([]);
  });
});
