import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { api, unwrap } from "@/api/client";
import { ActionBlock, RemediationPage } from "@/pages/RemediationPage";
import { useAuthStore, type DemoRole } from "@/stores/authStore";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

const KEX_FINDING = "f1d10000-0000-4000-8000-000000000001";
const MX1 = "a55e7000-0000-4000-8000-000000000001";

beforeAll(installTestMocks);
beforeEach(() => resetApp("tenant-a", "analyst"));

/** Create a plan as the analyst through the real mock contract (POST plan → poll job → resource_id). */
async function createPlanAsAnalyst(): Promise<string> {
  const job = await unwrap(api.POST("/api/v1/remediation/plans", { body: { finding_ids: [KEX_FINDING], target_asset_ids: [MX1] } }));
  for (let i = 0; i < 6; i++) {
    const status = await unwrap(api.GET("/api/v1/jobs/{job_id}", { params: { path: { job_id: job.job_id } } }));
    if (status.resource_id) return status.resource_id;
  }
  throw new Error("plan job did not finish");
}

function switchRole(role: DemoRole) {
  act(() => useAuthStore.getState().setRole(role));
}

async function openPlanAs(role: DemoRole) {
  const planId = await createPlanAsAnalyst();
  resetAppKeepingData(role);
  const user = userEvent.setup();
  renderPage(<RemediationPage />, { route: `/remediation?plan=${planId}` });
  const hashEl = await screen.findByLabelText("plan hash");
  const prefix = (hashEl.textContent ?? "").split(" ")[0];
  return { user, planId, prefix };
}

/** Switch role without wiping mock data (the plan must survive the role change). */
function resetAppKeepingData(role: DemoRole) {
  useAuthStore.setState({ role, token: null, tokenStatus: "idle", tokenError: null });
}

async function decide(user: ReturnType<typeof userEvent.setup>, prefix: string, decision: "approve" | "deny") {
  await user.type(screen.getByLabelText(/Reason/), decision === "approve" ? "Scoped lab endpoints only" : "Not during the demo window");
  if (decision === "approve") {
    await user.type(screen.getByLabelText(/first 8 characters/), prefix);
    await user.click(screen.getByRole("button", { name: /Approve exact plan/ }));
  } else {
    await user.click(screen.getByRole("button", { name: "Deny" }));
  }
}

describe("/remediation", { timeout: 15_000 }, () => {
  it("shows live backend action types and flat details without inventing reversibility", () => {
    render(<ActionBlock index={0} action={{ action_type: "enable_hybrid_pqc", subject: "mail.outbound", profile: "HYBRID_PQC_V1", allow_legacy_fallback: false }} />);
    expect(screen.getByText("enable_hybrid_pqc")).toBeInTheDocument();
    expect(screen.getByText("mail.outbound")).toBeInTheDocument();
    expect(screen.getByText("HYBRID_PQC_V1")).toBeInTheDocument();
    expect(screen.getByText("Reversibility not specified")).toBeInTheDocument();
    expect(screen.queryByText("Not reversible")).not.toBeInTheDocument();
  });

  it("plans are not visible to the analyst who proposed them (server RBAC)", async () => {
    const planId = await createPlanAsAnalyst();
    renderPage(<RemediationPage />, { route: `/remediation?plan=${planId}` });
    expect(await screen.findByText(/Access denied \(POLICY_DENIED\)/)).toBeInTheDocument();
  });

  it("shows the exact plan: hash, before/after diff, residual risk", async () => {
    await openPlanAs("approver");
    const diff = screen.getByRole("table", { name: "Action 1 before and after" });
    expect(within(diff).getAllByText("changed").length).toBeGreaterThanOrEqual(2);
    expect(within(diff).getByText("HYBRID_PQC_V1")).toBeInTheDocument();
    // Shown as a highlighted effect (the raw plan JSON below also contains it).
    expect(screen.getAllByText(/Residual risk: transport key exchange/).some((el) => el.tagName === "LI")).toBe(true);
    expect(screen.getByText("Awaiting approval")).toBeInTheDocument();
  });

  it("approve requires typing the hash prefix; then operator executes and verification is honestly partial", async () => {
    const { user, prefix } = await openPlanAs("approver");
    const approve = screen.getByRole("button", { name: /Approve exact plan/ });
    await user.type(screen.getByLabelText(/Reason/), "Scoped lab endpoints only");
    expect(approve).toBeDisabled();
    await user.type(screen.getByLabelText(/first 8 characters/), "ffffffff");
    expect(screen.getByText("Does not match this plan's hash.")).toBeInTheDocument();
    expect(approve).toBeDisabled();
    await user.clear(screen.getByLabelText(/first 8 characters/));
    await user.type(screen.getByLabelText(/first 8 characters/), prefix);
    await user.click(approve);
    expect(await screen.findByText(/Approved by approver@tenant-a.local/)).toBeInTheDocument();

    switchRole("operator");
    const approvalInput = (await screen.findByLabelText("Approval ID")) as HTMLInputElement;
    expect(approvalInput.value).toMatch(/^[0-9a-f-]{36}$/);
    await user.click(await screen.findByRole("button", { name: /Execute approved plan/ }));
    expect(await screen.findByText(/action_id [0-9a-f-]{36}/, {}, { timeout: 8000 })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Run independent verification/ }));
    expect(await screen.findByText(/Partial is the honest result/, {}, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Verification before and after" })).toHaveTextContent("KEX_CLASSICAL still open");
    expect(screen.getByRole("button", { name: /Roll back/ })).toBeDisabled();
  }, 20000);

  it("a denied plan never executes, even with its approval id (409, nothing executed)", async () => {
    const { user, prefix } = await openPlanAs("approver");
    await decide(user, prefix, "deny");
    const record = await screen.findByText(/approval_id [0-9a-f-]{36}/);
    const approvalId = /approval_id ([0-9a-f-]{36})/.exec(record.textContent ?? "")![1];
    expect(screen.getByText(/Denied plans never execute/)).toBeInTheDocument();

    switchRole("operator");
    const input = await screen.findByLabelText("Approval ID");
    await user.clear(input);
    await user.type(input, approvalId);
    await user.click(await screen.findByRole("button", { name: /Execute approved plan/ }));
    const alert = await screen.findByText(/Execution denied by the server \(PLAN_DENIED\)/);
    expect(alert.closest("[role='alert']")).toHaveTextContent("nothing was executed");
  });

  it("an operator cannot approve (role separation enforced by the server)", async () => {
    const { user, prefix } = await openPlanAs("operator");
    await decide(user, prefix, "approve");
    await waitFor(() => expect(screen.getByText(/Decision denied by the server \(POLICY_DENIED\)/)).toBeInTheDocument());
    expect(screen.getByText("Awaiting approval")).toBeInTheDocument();
  });

  it("has no detectable accessibility violations on a plan", async () => {
    await openPlanAs("approver");
    expect((await axe(document.body.firstElementChild as HTMLElement)).violations).toEqual([]);
  });
});
