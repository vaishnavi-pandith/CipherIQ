import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { Route, Routes } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => {
  window.localStorage.clear();
  resetApp("tenant-a", "analyst");
});

function renderShell(route = "/overview") {
  return renderPage(
    <Routes>
      <Route element={<Layout />}>
        <Route path="/overview" element={<div>Overview Content</div>} />
        <Route path="/policies" element={<div>Policies Content</div>} />
        <Route path="/admin" element={<div>Admin Content</div>} />
      </Route>
    </Routes>,
    { route },
  );
}

describe("Layout shell navigation", () => {
  it("shows only the 9 core flow links in the sidebar and keeps non-flow links in the gear menu", () => {
    renderShell("/overview");

    const primaryNav = screen.getByRole("navigation", { name: "Primary navigation" });
    const expectedCore = [
      "Guided Demo",
      "Overview",
      "Forensics",
      "Findings",
      "Quantum Posture",
      "GraphRAG",
      "Agents",
      "Remediation",
      "Secure Mail",
    ];
    for (const label of expectedCore) {
      expect(within(primaryNav).getByRole("link", { name: label })).toBeInTheDocument();
    }

    for (const nonFlow of ["Assets", "Anomaly ML", "Keys", "Policies", "Reports", "Admin"]) {
      expect(within(primaryNav).queryByRole("link", { name: nonFlow })).not.toBeInTheDocument();
    }
  });

  it("collapses to icon-only mode while preserving accessible labels and persists to localStorage", async () => {
    const user = userEvent.setup();
    const { container } = renderShell("/overview");

    await user.click(screen.getByRole("button", { name: "Collapse sidebar" }));

    expect(window.localStorage.getItem("cipheriq.sidebarCollapsed")).toBe("true");
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
    const primaryNav = screen.getByRole("navigation", { name: "Primary navigation" });
    expect(within(primaryNav).getByRole("link", { name: "Guided Demo" })).toBeInTheDocument();
    expect(within(primaryNav).getByRole("link", { name: "Secure Mail" })).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);

    await user.click(screen.getByRole("button", { name: "Expand sidebar" }));
    expect(window.localStorage.getItem("cipheriq.sidebarCollapsed")).toBe("false");
    expect(screen.getByRole("button", { name: "Collapse sidebar" })).toBeInTheDocument();
  });

  it("opens the top-right gear settings popover with all 6 non-flow items and closes on Escape or navigation", async () => {
    const user = userEvent.setup();
    const { container } = renderShell("/policies");

    const gearBtn = screen.getByRole("button", { name: "Settings and tools" });
    expect(gearBtn).toHaveAttribute("aria-expanded", "false");
    expect(gearBtn.className).toContain("border-[#0A66FF]");

    await user.click(gearBtn);
    expect(gearBtn).toHaveAttribute("aria-expanded", "true");

    const settingsNav = screen.getByRole("navigation", { name: "Settings and tools" });
    for (const label of ["Assets", "Anomaly ML", "Keys", "Policies", "Reports", "Admin"]) {
      expect(within(settingsNav).getByRole("link", { name: new RegExp(label) })).toBeInTheDocument();
    }
    expect((await axe(container)).violations).toEqual([]);

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("navigation", { name: "Settings and tools" })).not.toBeInTheDocument();

    await user.click(gearBtn);
    await user.click(screen.getByRole("link", { name: /Admin/ }));
    expect(screen.getByText("Admin Content")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Settings and tools" })).not.toBeInTheDocument();
  });

  it("passes axe accessibility checks in expanded state", async () => {
    const { container } = renderShell("/overview");
    expect((await axe(container)).violations).toEqual([]);
  });
});
