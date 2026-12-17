import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { api, unwrap } from "@/api/client";
import { MOCK_SCOPE_ID } from "@/lib/constants";
import { AgentsPage } from "@/pages/AgentsPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

// React Flow needs real layout; the accessible role table carries the same state in jsdom.
vi.mock("@/components/agents/AgentFlowGraph", () => ({
  AgentFlowGraph: () => <div data-testid="agent-flow" />,
}));

beforeAll(installTestMocks);
beforeEach(() => resetApp("tenant-a", "analyst"));

async function startRun() {
  const user = userEvent.setup();
  renderPage(<AgentsPage />, { route: "/agents" });
  await screen.findByText("mx1.lab.cipheriq.test");
  await user.click(screen.getByRole("button", { name: /Start run/ }));
  await screen.findByRole("table", { name: "Agent events" });
  return user;
}

describe("/agents", { timeout: 15_000 }, () => {
  it("streams a run: all six roles plus supervisor, redacted feed, plan awaiting a human", async () => {
    await startRun();
    const roles = screen.getByRole("table", { name: "Agent roles" });
    for (const name of ["Supervisor", "Reconnaissance", "Risk Intelligence", "Threat Intelligence", "Compliance", "Remediation", "Verification"]) {
      expect(within(roles).getByText(name)).toBeInTheDocument();
    }
    const feed = screen.getByRole("table", { name: "Agent events" });
    await waitFor(() => expect(within(feed).getAllByRole("row").length).toBeGreaterThan(10));
    // The tool gateway refused a direct server change; the denial is visible, not hidden.
    expect(within(feed).getByText(/WRITE_TOOL_NOT_ALLOWED/)).toBeInTheDocument();
    expect(within(feed).getAllByText("redacted").length).toBeGreaterThan(0);
    const link = await screen.findByRole("link", { name: /Review plan/ });
    expect(link.getAttribute("href")).toMatch(/^\/remediation\?plan=[0-9a-f-]{36}$/);
    expect(screen.getByRole("list", { name: "Run stage" }).querySelector("[aria-current='step']")).toHaveTextContent("Awaiting approval");
  });

  it("cancels a run with a reason and stops it", async () => {
    const user = await startRun();
    await user.click(await screen.findByRole("button", { name: /Cancel run/ }));
    await user.type(screen.getByLabelText("Reason for cancelling"), "Demo stop");
    await user.click(screen.getByRole("button", { name: "Confirm cancel" }));
    expect(await screen.findByText("Stage: Cancelled")).toBeInTheDocument();
    expect(await screen.findByText("agent.cancelled")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: /Cancel run/ })).toBeDisabled());
  });

  it("server RBAC denies a viewer from starting a run (fail-closed message)", async () => {
    resetApp("tenant-a", "viewer");
    const user = userEvent.setup();
    renderPage(<AgentsPage />, { route: "/agents" });
    await screen.findByText("mx1.lab.cipheriq.test");
    await user.click(screen.getByRole("button", { name: /Start run/ }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Start run denied by the server (POLICY_DENIED)");
    expect(alert).toHaveTextContent("nothing was executed");
  });

  it("a run created in tenant-a is not visible from tenant-b", async () => {
    const { run_id } = await unwrap(
      api.POST("/api/v1/agents/runs", {
        body: { objective: "Cross-tenant probe", target_asset_ids: ["a55e7000-0000-4000-8000-000000000001"], scope_id: MOCK_SCOPE_ID },
      }),
    );
    resetApp("tenant-b", "analyst");
    renderPage(<AgentsPage />, { route: `/agents?run=${run_id}` });
    expect(await screen.findByText(/AGENT_RUN_NOT_FOUND/)).toBeInTheDocument();
    expect(screen.queryByText("Cross-tenant probe")).not.toBeInTheDocument();
  });

  it("has no detectable accessibility violations with a live run", async () => {
    await startRun();
    await screen.findByRole("link", { name: /Review plan/ });
    expect((await axe(document.body.firstElementChild as HTMLElement)).violations).toEqual([]);
  });
});
