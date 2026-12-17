import { expect, test } from "@playwright/test";
import { expectNoSeriousA11yViolations, switchContext, syntheticPcapng, waitForSettled } from "./fixtures";

/**
 * Automated 7-step demo journey (docs/testing/demo.md, Sprint 3 QA-01) in MOCK MODE.
 * Covers Forensics → Quantum Posture → GraphRAG → Agents → Remediation/Approval →
 * Secure Mail → Assets Drilldown → Reports Export/Manifest → Admin Health/Audit Logs.
 */
test.describe("Sprint 3 — 7-step end-to-end journey (mock mode)", () => {
  test("full 7-step demo loop with reporting, RBAC, and accessibility verification", async ({ page }) => {
    test.setTimeout(90_000);

    // Step 1-2: Upload capture, inspect posture & graph exposure
    await page.goto("/forensics");
    await page.getByLabel("Capture file").setInputFiles({
      name: "demo-s01.pcapng",
      mimeType: "application/octet-stream",
      buffer: syntheticPcapng(),
    });
    await page.getByRole("button", { name: /Upload & ingest/ }).click();
    await expect(page.getByRole("progressbar", { name: "Capture ingest progress" })).toHaveAttribute(
      "aria-valuenow",
      "100",
      { timeout: 15_000 },
    );

    await page.goto("/quantum");
    await waitForSettled(page);
    await expect(page.getByText("HNDL exposed")).toBeVisible();

    await page.goto("/graph");
    await page.getByLabel("Asset").selectOption({ label: "mx1.lab.cipheriq.test" });
    await page.getByRole("button", { name: "Run query" }).click();
    await expect(page.getByText(/8 nodes · 7 edges/)).toBeVisible();

    // Step 3-6: Agents run, remediation plan approval & partial verification, assets drilldown
    await page.goto("/agents");
    await page.getByRole("button", { name: /Start run/ }).click();
    const review = page.getByRole("link", { name: /Review plan/ });
    await expect(review).toBeVisible({ timeout: 30_000 });
    await review.click();

    await switchContext(page, { role: "approver" });
    const hash = (await page.getByLabel("plan hash").textContent())?.split(" ")[0] ?? "";
    await page.getByLabel(/Reason/).fill("7-step E2E demo approval");
    await page.getByLabel(/first 8 characters/).fill(hash);
    await page.getByRole("button", { name: /Approve exact plan/ }).click();
    await expect(page.getByText(/Approved by approver@tenant-a.local/)).toBeVisible();

    await switchContext(page, { role: "operator" });
    await page.getByRole("button", { name: /Execute approved plan/ }).click();
    await expect(page.getByText(/action_id [0-9a-f-]{36}/)).toBeVisible({ timeout: 15_000 });
    await page.getByRole("button", { name: /Run independent verification/ }).click();
    await expect(page.getByText(/Partial is the honest result/)).toBeVisible({ timeout: 15_000 });

    await page.goto("/assets");
    await switchContext(page, { role: "analyst" });
    await page.getByRole("button", { name: "Inspect evidence for mx1.lab.cipheriq.test" }).click();
    await expect(page.getByText(/Asset Evidence Drilldown/)).toBeVisible();

    // Step 7: /reports (analyst 403 -> auditor export PDF & inspect manifest) + /admin
    await page.goto("/reports");
    await expect(page.getByText(/Access denied \(POLICY_DENIED\)/)).toBeVisible();

    await switchContext(page, { role: "auditor" });
    await expect(page.getByText("Baseline Lab Assessment (Synthetic)")).toBeVisible();
    await page.getByLabel("Export format").selectOption("pdf");
    await page.getByLabel(/Snapshot label/).fill("Final Eval Demo Pack");
    await page.getByRole("button", { name: /Generate report/ }).click();
    await expect(page.getByText("Final Eval Demo Pack")).toBeVisible();
    await expect(page.getByRole("table", { name: "Evidence manifest" })).toBeVisible();
    await expectNoSeriousA11yViolations(page);

    await page.getByRole("link", { name: "Admin" }).click();
    await waitForSettled(page);
    await expect(page.getByText(/API Liveness/)).toBeVisible();
    await expect(page.getByRole("table", { name: "Audit logs" })).toContainText("report.generated");
    await expectNoSeriousA11yViolations(page);
  });
});
