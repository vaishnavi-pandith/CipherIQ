import { expect, test } from "@playwright/test";
import { expectNoSeriousA11yViolations, switchContext, waitForSettled } from "./fixtures";

/**
 * Eval 2 checklist (team-execution-plan.md, Sprint 2) in MOCK MODE: synthetic agent script,
 * synthetic approval gateway and synthetic mail bridge. Live-mode verification is GAP-012/GAP-017.
 */
test.describe("Eval 2 journey (mock mode)", () => {
  test("agents → plan → approve exact hash → execute → independent verification", async ({ page }) => {
    test.setTimeout(90_000);
    await page.goto("/agents");
    await waitForSettled(page);
    await page.getByRole("button", { name: /Start run/ }).click();

    const roles = page.getByRole("table", { name: "Agent roles" });
    await expect(roles).toBeVisible();
    await expect(page.locator(".react-flow__node")).toHaveCount(7);
    await expect(page.getByText("WRITE_TOOL_NOT_ALLOWED", { exact: false })).toBeVisible({ timeout: 30_000 });
    const review = page.getByRole("link", { name: /Review plan/ });
    await expect(review).toBeVisible({ timeout: 30_000 });
    await review.click();

    // Analysts propose; they cannot read or approve plans.
    await expect(page.getByText(/Access denied \(POLICY_DENIED\)/)).toBeVisible();
    await switchContext(page, { role: "approver" });
    const hash = (await page.getByLabel("plan hash").textContent())?.split(" ")[0] ?? "";
    await page.getByLabel(/Reason/).fill("Scoped to enrolled lab endpoints");
    await expect(page.getByRole("button", { name: /Approve exact plan/ })).toBeDisabled();
    await page.getByLabel(/first 8 characters/).fill(hash);
    await page.getByRole("button", { name: /Approve exact plan/ }).click();
    await expect(page.getByText(/Approved by approver@tenant-a.local/)).toBeVisible();

    await switchContext(page, { role: "operator" });
    await page.getByRole("button", { name: /Execute approved plan/ }).click();
    await expect(page.getByText(/action_id [0-9a-f-]{36}/)).toBeVisible({ timeout: 15_000 });
    await page.getByRole("button", { name: /Run independent verification/ }).click();
    await expect(page.getByText(/Partial is the honest result/)).toBeVisible({ timeout: 15_000 });
    await expectNoSeriousA11yViolations(page);
  });

  test("secure mail: verified delivery, held revoked recipient, tamper rejected, relay ciphertext only", async ({ page }) => {
    await page.goto("/mail");
    await expect(page.getByText(/SYNTHETIC BRIDGE/)).toBeVisible();

    await page.getByLabel(/Subject/).fill("Board pack");
    await page.getByLabel(/Message/).fill("Quarterly numbers attached");
    await page.getByLabel(/Attachments/).setInputFiles({ name: "q3.csv", mimeType: "text/csv", buffer: Buffer.from("quarter,revenue\nQ3,42\n") });
    await page.getByRole("button", { name: /Protect & send/ }).click();
    const inbox = page.getByRole("list", { name: "Inbox messages" });
    await expect(inbox.getByText("PQC verified")).toBeVisible();
    await inbox.getByText("Board pack").click();
    const reader = page.getByRole("region", { name: "Message reader" });
    await expect(reader.getByText("Quarterly numbers attached")).toBeVisible();
    await expect(reader.getByText("q3.csv")).toBeVisible();

    await page.getByRole("button", { name: "Inspect relay copy" }).click();
    await expect(page.getByText("No plaintext on relay")).toBeVisible();
    await page.getByRole("button", { name: /Tamper ciphertext/ }).click();
    await expect(inbox.getByText("SIGNATURE_INVALID")).toBeVisible();

    await page.getByLabel("To", { exact: true }).fill("carol@lab.cipheriq.test");
    await page.getByLabel(/Subject/).fill("Merger memo");
    await page.getByLabel(/Message/).fill("confidential");
    await page.getByRole("button", { name: /Protect & send/ }).click();
    await expect(page.getByText(/No silent downgrade/)).toBeVisible();
    await expectNoSeriousA11yViolations(page);
  });
});
