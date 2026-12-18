import fs from "node:fs";
import path from "node:path";
import { chromium } from "../../frontend/node_modules/playwright/index.mjs";

const BASE_URL = "http://localhost:5173";
const OUT_DIR = path.resolve("tmp/pdfs/screenshots");
fs.mkdirSync(OUT_DIR, { recursive: true });

async function ensureRole(page, role) {
  const selector = page.getByLabel("RBAC role selector");
  const current = await selector.inputValue();
  if (current !== role) {
    await selector.selectOption(role);
  }
  await page.waitForSelector(`text=Signed in: ${role}@tenant-a.local`, { timeout: 15000 });
  await page.waitForTimeout(500);
}

async function waitSettled(page, extraMs = 700) {
  await page.waitForLoadState("networkidle").catch(() => {});
  await page.waitForTimeout(extraMs);
}

async function shot(page, filename) {
  const outPath = path.join(OUT_DIR, filename);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(200);
  await page.screenshot({ path: outPath, fullPage: false });
  const size = fs.statSync(outPath).size;
  console.log(`[shot] ${filename} (${size} bytes)`);
}

async function main() {
  const browser = await chromium.launch({
    executablePath: "/usr/bin/chromium",
    headless: true,
    args: [
      "--no-sandbox",
      "--disable-gpu",
      "--host-resolver-rules=MAP localhost 127.0.0.1",
    ],
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 960 },
    deviceScaleFactor: 2,
  });
  const page = await context.newPage();

  // Initialize localStorage cleanly before navigating.
  await page.goto(`${BASE_URL}/overview`, { waitUntil: "domcontentloaded", timeout: 20000 });
  await page.evaluate(() => {
    window.localStorage.setItem("cipheriq.sidebarCollapsed", "false");
  });
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector("text=LIVE MODE", { timeout: 15000 });
  await ensureRole(page, "analyst");

  // 1. /demo
  await page.goto(`${BASE_URL}/demo`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("text=Can someone collect an email today", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "01_demo.png");

  // 2. /overview
  await page.goto(`${BASE_URL}/overview`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("text=Assets", { timeout: 15000 });
  await waitSettled(page, 900);
  await shot(page, "02_overview.png");

  // 3. /forensics
  await page.goto(`${BASE_URL}/forensics`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("text=demo_01_mx_primary_lan_pqc_downgrade.pcap", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "03_forensics.png");

  // 4. /findings
  await page.goto(`${BASE_URL}/findings`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("table tbody tr", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "04_findings.png");

  // 5. /quantum
  await page.goto(`${BASE_URL}/quantum`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("text=Readiness by dimension", { timeout: 15000 });
  await waitSettled(page, 1000);
  await shot(page, "05_quantum.png");

  // 6. /graph
  await page.goto(`${BASE_URL}/graph`, { waitUntil: "domcontentloaded" });
  await page.getByLabel("Template").selectOption({ label: "Assets affected by algorithm" });
  await page.getByLabel("Algorithm").fill("RSA-2048");
  await page.waitForSelector('button:has-text("Run query"):not([disabled])', { timeout: 15000 });
  await page.click('button:has-text("Run query")');
  await waitSettled(page, 2000);
  await shot(page, "06_graph.png");

  // 7. /agents
  await page.goto(`${BASE_URL}/agents`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('button:has-text("Open run")', { timeout: 15000 }).catch(() => {});
  const openRunBtn = page.locator('button:has-text("Open run")').first();
  if (await openRunBtn.count()) {
    await openRunBtn.click();
  }
  await waitSettled(page, 1000);
  await shot(page, "07_agents.png");

  // 8. /remediation (approver role so approval controls render cleanly)
  await page.goto(`${BASE_URL}/remediation`, { waitUntil: "domcontentloaded" });
  await ensureRole(page, "approver");
  await page.waitForSelector('button:has-text("Open plan")', { timeout: 15000 }).catch(() => {});
  const openPlanBtn = page.locator('button:has-text("Open plan")').first();
  if (await openPlanBtn.count()) {
    await openPlanBtn.click();
  }
  await waitSettled(page, 900);
  await shot(page, "08_remediation.png");

  // 9. /mail (analyst)
  await page.goto(`${BASE_URL}/mail`, { waitUntil: "domcontentloaded" });
  await ensureRole(page, "analyst");
  await page.waitForSelector("text=Connected", { timeout: 15000 }).catch(() => {});
  await page.waitForSelector("text=PQC verified", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "09_mail.png");

  // Helper to open the Settings & tools gear menu and navigate inside the SPA
  async function goViaSettings(label) {
    await page.getByRole("button", { name: "Settings and tools" }).click();
    await page.waitForSelector("#settings-menu-panel", { timeout: 10000 });
    await page.locator("#settings-menu-panel").getByRole("link", { name: new RegExp(`^${label}`) }).click();
  }

  // 10. /assets
  await goViaSettings("Assets");
  await page.waitForSelector("table tbody tr", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "10_assets.png");

  // 11. /ml (capture Session anomalies view with scored rows)
  await goViaSettings("Anomaly ML");
  await page.waitForSelector("text=iforest-v2", { timeout: 15000 }).catch(() => {});
  await page.waitForSelector("text=Session anomalies", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 1000);
  await page.evaluate(() => {
    const el = Array.from(document.querySelectorAll("h2,h3,div")).find((n) => n.textContent?.trim() === "Session anomalies");
    if (el) el.scrollIntoView({ block: "center" });
  });
  await page.waitForTimeout(300);
  const mlOut = path.join(OUT_DIR, "11_ml.png");
  await page.screenshot({ path: mlOut, fullPage: false });
  console.log(`[shot] 11_ml.png (${fs.statSync(mlOut).size} bytes)`);

  // 12. /keys
  await goViaSettings("Keys");
  await page.waitForSelector("text=alice@cipheriq.test", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "12_keys.png");

  // 13. /policies
  await goViaSettings("Policies");
  await page.waitForSelector("text=Enterprise Outbound PQC Mandate", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "13_policies.png");

  // 14. /reports (auditor)
  await ensureRole(page, "auditor");
  await goViaSettings("Reports");
  await page.waitForSelector("text=Enterprise Tenant Q4 PQC Posture Baseline", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "14_reports.png");

  // 15. /admin (auditor)
  await goViaSettings("Admin");
  await page.waitForSelector("text=API Liveness", { timeout: 15000 }).catch(() => {});
  await waitSettled(page, 900);
  await shot(page, "15_admin.png");

  await browser.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
