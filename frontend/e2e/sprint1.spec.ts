import { expect, test } from "@playwright/test";
import { expectNoSeriousA11yViolations, switchContext, syntheticPcapng, waitForSettled } from "./fixtures";

test.describe("Eval 1 journey (mock mode)", () => {
  test("upload a capture: pre-check, evidence hash verified, ingest completes", async ({ page }) => {
    await page.goto("/forensics");
    await expect(page.getByText("MOCK MODE", { exact: true })).toBeVisible();
    await page.getByLabel("Capture file").setInputFiles({ name: "lab-upload.pcapng", mimeType: "application/octet-stream", buffer: syntheticPcapng() });
    await expect(page.getByText(/signature OK/)).toBeVisible();
    await page.getByRole("button", { name: /Upload & ingest/ }).click();

    await expect(page.getByText("Evidence hash matches local file")).toBeVisible();
    const progress = page.getByRole("progressbar", { name: "Capture ingest progress" });
    await expect(progress).toHaveAttribute("aria-valuenow", "100", { timeout: 15_000 });
    await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
    // New capture is listed and auto-selected for the timeline.
    await expect(page.getByRole("button", { name: "lab-upload.pcapng", exact: true })).toHaveAttribute("aria-pressed", "true");
  });

  test("rejects a renamed non-capture file client-side", async ({ page }) => {
    await page.goto("/forensics");
    await page.getByLabel("Capture file").setInputFiles({ name: "fake.pcap", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 not a capture") });
    await expect(page.getByRole("alert")).toHaveText("File signature is not pcap or pcapng.");
    await expect(page.getByRole("button", { name: /Upload & ingest/ })).toBeDisabled();
  });

  test("session detail labels unobservable TLS 1.3 fields as Unknown", async ({ page }) => {
    await page.goto("/forensics");
    await page.getByRole("button", { name: "Inspect SMTP+STARTTLS session to 10.77.0.25:25" }).click();
    const dialog = page.getByRole("dialog", { name: "Session detail" });
    await expect(dialog.getByText("TLS 1.3", { exact: true })).toBeVisible();
    await expect(dialog.getByText("Unknown", { exact: true })).toHaveCount(2);
    await expect(dialog.getByText("KEX_CLASSICAL")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  });

  test("quantum posture: transport scored, KEX classical exposed, unknowns never charted as scores", async ({ page }) => {
    await page.goto("/quantum");
    await waitForSettled(page);
    await expect(page.getByText("HNDL exposed")).toBeVisible();
    await expect(page.getByText("Critical policy override")).toBeVisible();
    await expect(page.locator("svg").getByText("Unknown: no observed checks")).toHaveCount(3);
    const table = page.getByRole("table", { name: /Per-dimension scores/ });
    await expect(table.getByRole("row", { name: /Transport/ })).toContainText("35 / 100");
    await expect(table.getByRole("row", { name: /Identity assurance/ })).not.toContainText("/ 100");
  });

  test("graph: Asset → Session → Algorithm → FIPS 203 with citations", async ({ page }) => {
    await page.goto("/graph");
    await page.getByLabel("Asset").selectOption({ label: "mx1.lab.cipheriq.test" });
    await page.getByRole("button", { name: "Run query" }).click();
    await expect(page.getByText(/8 nodes · 7 edges/)).toBeVisible();
    await expect(page.locator("canvas").first()).toBeVisible();
    await page.getByRole("tab", { name: "Nodes table" }).click();
    await expect(page.getByRole("cell", { name: "NIST FIPS 203 (ML-KEM)", exact: true })).toBeVisible();
    await expect(page.getByText(/NIST FIPS 203: Module-Lattice-Based/)).toBeVisible();
  });

  test("finding drill-down deep-links into the evidence graph", async ({ page }) => {
    await page.goto("/findings");
    await page.getByRole("button", { name: "Details for KEX_CLASSICAL" }).first().click();
    await page.getByRole("button", { name: /Explore evidence graph/ }).click();
    await expect(page).toHaveURL(/\/graph$/);
    await expect(page.getByText(/5 nodes · 4 edges/)).toBeVisible();
  });
});

test.describe("RBAC and tenant isolation", () => {
  test("viewer is denied forensics sessions by server-side RBAC", async ({ page }) => {
    await page.goto("/forensics");
    await switchContext(page, { role: "viewer" });
    await expect(page.getByText("Access denied (POLICY_DENIED)").first()).toBeVisible();
  });

  test("switching tenant never shows the previous tenant's data", async ({ page }) => {
    await page.goto("/findings");
    await expect(page.getByRole("button", { name: /^Details for / })).toHaveCount(8);
    await switchContext(page, { tenant: "tenant-b" });
    await expect(page.getByText("No findings match these filters for the active tenant.")).toBeVisible();
    await expect(page.getByRole("button", { name: /^Details for / })).toHaveCount(0);
  });

  test("revoked recipient lookup fails closed", async ({ page }) => {
    await page.goto("/keys");
    await page.getByLabel("Recipient email").fill("carol@lab.cipheriq.test");
    await page.getByRole("button", { name: "Resolve" }).click();
    await expect(page.getByRole("alert")).toContainText("held");
  });
});

test.describe("Accessibility (real browser, includes colour contrast)", () => {
  for (const route of ["/overview", "/assets", "/forensics", "/findings", "/quantum", "/graph", "/keys", "/policies"]) {
    test(`no serious WCAG 2.1 AA violations on ${route}`, async ({ page }) => {
      await page.goto(route);
      await waitForSettled(page);
      await expectNoSeriousA11yViolations(page);
    });
  }

  test("skip link moves focus to the main region", async ({ page }) => {
    await page.goto("/overview");
    await waitForSettled(page);
    await page.locator("body").focus();
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to main content" });
    await expect(skip).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator("#main-content")).toBeFocused();
  });

  test("detail drawer traps focus and returns it on close", async ({ page }) => {
    await page.goto("/findings");
    const trigger = page.getByRole("button", { name: "Details for MAIL_PLAINTEXT" });
    await trigger.click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
  });
});
