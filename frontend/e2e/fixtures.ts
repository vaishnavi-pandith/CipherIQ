import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

/** Minimal valid pcapng: one 28-byte Section Header Block (synthetic, no packets, no real traffic). */
export function syntheticPcapng(): Buffer {
  const buf = Buffer.alloc(28);
  buf.writeUInt32LE(0x0a0d0d0a, 0); // block type
  buf.writeUInt32LE(28, 4); // block length
  buf.writeUInt32LE(0x1a2b3c4d, 8); // byte-order magic
  buf.writeUInt16LE(1, 12); // major
  buf.writeUInt16LE(0, 14); // minor
  buf.writeBigInt64LE(-1n, 16); // section length unknown
  buf.writeUInt32LE(28, 24); // trailing block length
  return buf;
}

/** Wait until the page has settled: header issued a token and no skeleton/loading status remains. */
export async function waitForSettled(page: Page): Promise<void> {
  await expect(page.getByText(/Signed in: /)).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.getByText("Loading page…")).toHaveCount(0);
}

/** WCAG 2.1 A/AA scan in a real browser (includes colour contrast); fails on serious/critical issues. */
export async function expectNoSeriousA11yViolations(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = results.violations
    .filter((v) => v.impact === "serious" || v.impact === "critical")
    .map((v) => ({ id: v.id, impact: v.impact, help: v.help, targets: v.nodes.slice(0, 5).map((n) => n.target.join(" ")) }));
  expect(serious, JSON.stringify(serious, null, 2)).toEqual([]);
}

export async function switchContext(page: Page, opts: { tenant?: string; role?: string }): Promise<void> {
  if (opts.tenant) await page.getByLabel("Tenant selector").selectOption(opts.tenant);
  if (opts.role) await page.getByLabel("RBAC role selector").selectOption(opts.role);
  await expect(page.getByText(new RegExp(`Signed in: ${opts.role ?? "\\w+"}@${opts.tenant ?? "tenant-a"}`))).toBeVisible();
}
