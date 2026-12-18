import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { MailSecurityFlow } from "@/components/mail/MailSecurityFlow";

describe("MailSecurityFlow", () => {
  it("renders protected, held, and tampered outcomes and allows walkthrough replay", async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();

    const { rerender, container } = render(
      <MailSecurityFlow state={{ scenario: "verified", source: "live" }} onSelectWalkthrough={onSelect} />,
    );
    expect(screen.getByText("Live observed event")).toBeInTheDocument();
    expect(screen.getByText(/Verified & opened locally/)).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);

    await user.click(screen.getByRole("button", { name: /Revoked hold/ }));
    expect(onSelect).toHaveBeenCalledWith("held");

    rerender(
      <MailSecurityFlow
        state={{ scenario: "held", source: "walkthrough", recipient: "carol@lab.cipheriq.test" }}
        onSelectWalkthrough={onSelect}
      />,
    );
    expect(screen.getByText(/Held before leaving Alice's device/)).toBeInTheDocument();

    rerender(
      <MailSecurityFlow state={{ scenario: "tampered", source: "live" }} onSelectWalkthrough={onSelect} />,
    );
    expect(screen.getAllByText(/Modified message rejected/).length).toBeGreaterThanOrEqual(1);
    expect((await axe(container)).violations).toEqual([]);
  });
});
