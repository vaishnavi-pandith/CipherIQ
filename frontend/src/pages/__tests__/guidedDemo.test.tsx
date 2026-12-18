import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { GuidedDemoPage } from "@/pages/GuidedDemoPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp("tenant-a", "analyst"));

describe("/demo GuidedDemoPage", () => {
  it("walks through all 5 stages with plain-language explanations and honest verification", async () => {
    const user = userEvent.setup();
    const { container } = renderPage(<GuidedDemoPage />, { route: "/demo" });

    expect(
      screen.getByText(/Can someone collect an email today and read it when quantum computers become powerful enough/i),
    ).toBeInTheDocument();
    expect(await screen.findByText(/Stage 1 · Observe real traffic/)).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);

    // Stage 2: Explain
    await user.click(screen.getByRole("button", { name: /Next step/ }));
    expect(screen.getByText(/1\. Collect today/)).toBeInTheDocument();
    expect(screen.getByText(/Potential future exposure/)).toBeInTheDocument();

    // Stage 3: Investigate
    await user.click(screen.getByRole("button", { name: /Next step/ }));
    expect(screen.getByText(/Stage 3 · Investigate & connect evidence/)).toBeInTheDocument();

    // Stage 4: Protect (includes animated MailSecurityFlow)
    await user.click(screen.getByRole("button", { name: /Next step/ }));
    expect(screen.getByText(/How message protection works/)).toBeInTheDocument();

    // Stage 5: Verify (honest two-row separation)
    await user.click(screen.getByRole("button", { name: /Next step/ }));
    expect(screen.getByText(/1\. Message protection/)).toBeInTheDocument();
    expect(screen.getAllByText(/Not enough evidence yet/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/2\. Mail transport/)).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });
});
