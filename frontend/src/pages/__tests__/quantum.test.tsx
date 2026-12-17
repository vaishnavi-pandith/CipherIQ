import { screen, within } from "@testing-library/react";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { QuantumPage } from "@/pages/QuantumPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp("tenant-a", "viewer"));

describe("/quantum", () => {
  it("shows five dimensions with Unknown (never 0 or 100) for unobserved ones", async () => {
    renderPage(<QuantumPage />);
    const table = await screen.findByRole("table", { name: /Per-dimension scores/ });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(5);
    const byName = (name: string) => rows.find((r) => within(r).queryByText(name))!;
    expect(within(byName("Transport")).getByText("35 / 100")).toBeInTheDocument();
    expect(within(byName("Message quantum resistance")).getByText("0 / 100")).toBeInTheDocument();
    for (const name of ["Identity assurance", "Message integrity", "Key management"]) {
      const row = byName(name);
      expect(within(row).getAllByText("Unknown").length).toBeGreaterThan(0);
      expect(within(row).queryByText(/\/ 100/)).not.toBeInTheDocument();
    }
  });

  it("withholds an aggregate score while dimensions are unknown", async () => {
    renderPage(<QuantumPage />);
    expect(await screen.findByText(/No definitive aggregate score: 3 of 5 dimensions/)).toBeInTheDocument();
  });

  it("surfaces critical overrides prominently", async () => {
    renderPage(<QuantumPage />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Critical policy override");
    expect(alert).toHaveTextContent("MAIL_PLAINTEXT");
  });

  it("shows HNDL exposure, horizon and the phased roadmap", async () => {
    renderPage(<QuantumPage />);
    expect(await screen.findByText("HNDL exposed")).toBeInTheDocument();
    expect(screen.getByText("10 years")).toBeInTheDocument();
    expect(screen.getByText(/Enable message-level HYBRID_PQC_V1/)).toBeInTheDocument();
  });

  it("renders an all-unknown tenant honestly", async () => {
    resetApp("tenant-b", "viewer");
    renderPage(<QuantumPage />);
    expect(await screen.findByText(/No definitive aggregate score: 5 of 5 dimensions/)).toBeInTheDocument();
    expect(screen.getByText("No asset lifetime recorded")).toBeInTheDocument();
    expect(screen.getByText(/No roadmap yet/)).toBeInTheDocument();
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = renderPage(<QuantumPage />);
    await screen.findByRole("table", { name: /Per-dimension scores/ });
    expect((await axe(container)).violations).toEqual([]);
  });
});
