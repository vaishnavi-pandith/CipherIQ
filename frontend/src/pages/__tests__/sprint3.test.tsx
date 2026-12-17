import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { AdminPage } from "@/pages/AdminPage";
import { AssetsPage } from "@/pages/AssetsPage";
import { ReportsPage } from "@/pages/ReportsPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp("tenant-a", "auditor"));

describe("/reports", { timeout: 15_000 }, () => {
  it("denies non-auditor roles on report listing via server RBAC", async () => {
    resetApp("tenant-a", "analyst");
    renderPage(<ReportsPage />);
    expect(await screen.findByText(/Access denied \(POLICY_DENIED\)/)).toBeInTheDocument();
  });

  it("lets auditor generate a report and inspect its SHA-256 evidence manifest", async () => {
    const user = userEvent.setup();
    const { container } = renderPage(<ReportsPage />);

    expect(await screen.findByText("Baseline Lab Assessment (Synthetic)")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Export format"), "pdf");
    await user.type(screen.getByLabelText(/Snapshot label/), "Eval 3 Snapshot");
    await user.click(screen.getByRole("button", { name: /Generate report/ }));

    expect(await screen.findByText("Eval 3 Snapshot", {}, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Evidence manifest" })).toBeInTheDocument();
    expect(screen.getByText(/Residual Risks/)).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });
});

describe("/admin", { timeout: 15_000 }, () => {
  it("displays health cards and redacted audit logs for auditor", async () => {
    const { container } = renderPage(<AdminPage />);
    expect(await screen.findByText(/API Liveness/)).toBeInTheDocument();
    expect(await screen.findByText("capture.uploaded")).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });

  it("denies non-auditor roles on audit log listing via server RBAC", async () => {
    resetApp("tenant-a", "analyst");
    renderPage(<AdminPage />);
    expect(await screen.findByText(/Access denied \(POLICY_DENIED\)/)).toBeInTheDocument();
  });
});

describe("/assets drilldown", { timeout: 15_000 }, () => {
  it("filters assets and expands linked findings and sessions evidence", async () => {
    const user = userEvent.setup();
    resetApp("tenant-a", "analyst");
    renderPage(<AssetsPage />);

    expect(await screen.findByText("mx1.lab.cipheriq.test")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Search hostname or ID"), "mx1");
    expect(screen.queryByText("imap.lab.cipheriq.test")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Inspect evidence for mx1.lab.cipheriq.test" }));
    expect(await screen.findByText(/Asset Evidence Drilldown/)).toBeInTheDocument();
    const findingsTable = await screen.findByRole("table", { name: "Findings for mx1.lab.cipheriq.test" });
    expect(within(findingsTable).getByText("KEX_CLASSICAL")).toBeInTheDocument();
    const sessionsTable = await screen.findByRole("table", { name: "Sessions for mx1.lab.cipheriq.test" });
    expect(within(sessionsTable).getByText("SMTP+STARTTLS")).toBeInTheDocument();
  });
});
