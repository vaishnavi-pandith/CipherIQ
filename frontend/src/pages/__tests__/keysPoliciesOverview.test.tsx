import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { AssetsPage } from "@/pages/AssetsPage";
import { KeysPage } from "@/pages/KeysPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { PoliciesPage } from "@/pages/PoliciesPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp());

describe("/keys", () => {
  it("lists public bundles with status labels and no private material", async () => {
    const { container } = renderPage(<KeysPage />);
    expect(await screen.findByText("alice@lab.cipheriq.test")).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(within(table).getByText("Revoked")).toBeInTheDocument();
    expect(within(table).getAllByText("Active")).toHaveLength(2);
    // No private key fields or material may ever render (the description may mention private keys in prose).
    expect(container.textContent).not.toMatch(/private[_-]?key|PRIVATE-KEY|secret_key/i);
  });

  it("fails closed when a recipient has no active key", async () => {
    const user = userEvent.setup();
    renderPage(<KeysPage />);
    await user.type(screen.getByLabelText("Recipient email"), "carol@lab.cipheriq.test");
    await user.click(screen.getByRole("button", { name: /Resolve/ }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("held");
    expect(alert).toHaveTextContent("never silently downgraded");
  });

  it("resolves an active recipient", async () => {
    const user = userEvent.setup();
    renderPage(<KeysPage />);
    await user.type(screen.getByLabelText("Recipient email"), "bob@lab.cipheriq.test");
    await user.click(screen.getByRole("button", { name: /Resolve/ }));
    expect(await screen.findByText("epoch 1")).toBeInTheDocument();
  });

  it("filters by status", async () => {
    const user = userEvent.setup();
    renderPage(<KeysPage />);
    await screen.findByText("alice@lab.cipheriq.test");
    await user.selectOptions(screen.getByLabelText("Status"), "revoked");
    expect(await screen.findByText("carol@lab.cipheriq.test")).toBeInTheDocument();
    expect(screen.queryByText("alice@lab.cipheriq.test")).not.toBeInTheDocument();
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = renderPage(<KeysPage />);
    await screen.findByText("alice@lab.cipheriq.test");
    expect((await axe(container)).violations).toEqual([]);
  });
});

describe("/policies", () => {
  it("shows versions, enforcement status and conditions", async () => {
    const { container } = renderPage(<PoliciesPage />);
    expect(await screen.findByText("Require STARTTLS on all SMTP relays")).toBeInTheDocument();
    expect(screen.getByText("Draft (not enforced)")).toBeInTheDocument();
    expect(screen.getByText("Require starttls")).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });
});

describe("/overview", () => {
  it("summarizes assets, open findings, posture and HNDL", async () => {
    const { container } = renderPage(<OverviewPage />);
    expect(await screen.findByText(/3 dimension\(s\) unknown/)).toBeInTheDocument();
    expect(await screen.findByText("Exposed")).toBeInTheDocument();
    expect(await screen.findByLabelText("Open findings by severity")).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });

  it("shows empty states for tenant-b", async () => {
    resetApp("tenant-b", "viewer");
    renderPage(<OverviewPage />);
    expect(await screen.findByText("No open findings for this tenant.")).toBeInTheDocument();
  });
});

describe("/assets", () => {
  it("lists assets with lifetime and drill-down to findings", async () => {
    const { container } = renderPage(<AssetsPage />);
    expect(await screen.findByText("imap.lab.cipheriq.test")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Findings for mx1.lab.cipheriq.test" })).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });
});
