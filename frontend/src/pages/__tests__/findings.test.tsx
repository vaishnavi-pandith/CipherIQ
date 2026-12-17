import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { FindingsPage } from "@/pages/FindingsPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp());

const detailButtons = () => screen.findAllByRole("button", { name: /^Details for / });

describe("/findings", () => {
  it("lists all findings with rule versions and asset hostnames", async () => {
    renderPage(<FindingsPage />);
    expect(await detailButtons()).toHaveLength(8);
    expect(screen.getAllByText("mx1.lab.cipheriq.test").length).toBeGreaterThan(0);
  });

  it("applies the severity filter server-side", async () => {
    const user = userEvent.setup();
    renderPage(<FindingsPage />);
    await detailButtons();
    await user.selectOptions(screen.getByLabelText("Severity"), "critical");
    await screen.findByRole("button", { name: "Details for MAIL_PLAINTEXT" });
    expect(await detailButtons()).toHaveLength(1);
  });

  it("builds filter options from real data rather than invented enums", async () => {
    renderPage(<FindingsPage />);
    await detailButtons();
    const rule = screen.getByLabelText("Rule");
    expect(within(rule).getByRole("option", { name: "KEX_CLASSICAL" })).toBeInTheDocument();
    expect(within(rule).queryByRole("option", { name: "TLS_WEAK_CIPHER" })).not.toBeInTheDocument();
  });

  it("explains unknowns and HNDL limits in the detail drawer", async () => {
    const user = userEvent.setup();
    renderPage(<FindingsPage />);
    await user.click((await screen.findAllByRole("button", { name: "Details for KEX_CLASSICAL" }))[0]);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/exposure indicator/)).toBeInTheDocument();
    expect(within(dialog).getByText("REC-HYBRID-PQC-V1")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: /Open session evidence/ })).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: /Explore evidence graph/ })).toBeInTheDocument();
  });

  it("shows the unknown reason for an observability gap", async () => {
    const user = userEvent.setup();
    renderPage(<FindingsPage />);
    await user.click(await screen.findByRole("button", { name: "Details for OBSERVABILITY_GAP" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("note")).toHaveTextContent("TLS 1.3 encrypts the certificate");
  });

  it("scopes to an asset passed via router state", async () => {
    renderPage(<FindingsPage />, { state: { assetId: "a55e7000-0000-4000-8000-000000000003" } });
    await screen.findByRole("button", { name: "Clear asset scope" });
    expect(await detailButtons()).toHaveLength(2); // imap: CERT_INVALID + KEX_CLASSICAL
  });

  it("is readable by the viewer role", async () => {
    resetApp("tenant-a", "viewer");
    renderPage(<FindingsPage />);
    expect(await detailButtons()).toHaveLength(8);
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = renderPage(<FindingsPage />);
    await detailButtons();
    expect((await axe(container)).violations).toEqual([]);
  });
});
