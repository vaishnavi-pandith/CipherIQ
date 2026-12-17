import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { MailPage } from "@/pages/MailPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp("tenant-a", "analyst"));

async function compose(to: string, subject: string, body: string) {
  const user = userEvent.setup();
  const toInput = await screen.findByLabelText("To");
  await user.clear(toInput);
  await user.type(toInput, to);
  await user.tab();
  await user.type(screen.getByLabelText(/Subject/), subject);
  await user.type(screen.getByLabelText(/Message/), body);
  await user.click(screen.getByRole("button", { name: /Protect & send/ }));
  return user;
}

describe("/mail", { timeout: 15_000 }, () => {
  it("labels the synthetic bridge and shows both loopback endpoints", async () => {
    renderPage(<MailPage />);
    expect(await screen.findByText(/SYNTHETIC BRIDGE \(mock mode\)/)).toBeInTheDocument();
    expect(screen.getByText(/http:\/\/127\.0\.0\.1:8101/)).toBeInTheDocument();
    expect(screen.getByText(/http:\/\/127\.0\.0\.1:8102/)).toBeInTheDocument();
    expect(await screen.findByText(/bob@lab.cipheriq.test: HYBRID_PQC_V1 key active/)).toBeInTheDocument();
  });

  it("Alice → Bob: protected, PQC verified, body rendered as text only, plaintext dropped on close", async () => {
    renderPage(<MailPage />);
    const user = await compose("bob@lab.cipheriq.test", "Q3 board pack", "<b>not html</b> quarterly numbers");
    expect((await screen.findAllByText("Protected & submitted")).length).toBeGreaterThan(0);
    expect((screen.getByLabelText(/Subject/) as HTMLInputElement).value).toBe("");

    const inbox = await screen.findByRole("list", { name: "Inbox messages" });
    expect(within(inbox).getByText("PQC verified")).toBeInTheDocument();
    await user.click(within(inbox).getByText("Q3 board pack"));
    const reader = await screen.findByRole("region", { name: "Message reader" });
    expect(await within(reader).findByText("<b>not html</b> quarterly numbers")).toBeInTheDocument();
    expect(reader.querySelector("b")).toBeNull();

    await user.click(within(reader).getByRole("button", { name: "Close message" }));
    expect(screen.queryByText(/quarterly numbers/)).not.toBeInTheDocument();
  });

  it("S09: a revoked recipient is held with an explicit reason, never downgraded", async () => {
    renderPage(<MailPage />);
    await compose("carol@lab.cipheriq.test", "Merger memo", "confidential");
    expect(await screen.findByText(/carol@lab.cipheriq.test: Key revoked — will be held/)).toBeInTheDocument();
    expect(await screen.findByText(/No silent downgrade/)).toBeInTheDocument();
    expect(screen.getAllByText("RECIPIENT_KEY_REVOKED").length).toBeGreaterThan(0);
  });

  it("S08: relay holds ciphertext only; tampered and replayed copies are rejected without plaintext", async () => {
    renderPage(<MailPage />);
    const user = await compose("bob@lab.cipheriq.test", "Wire instructions", "Account 12345678");
    await screen.findAllByText("Protected & submitted");

    await user.click(await screen.findByRole("button", { name: "Inspect relay copy" }));
    expect(await screen.findByText("No plaintext on relay")).toBeInTheDocument();
    expect(screen.getByText("application/x-cipheriq-envelope")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Tamper ciphertext/ }));
    await user.click(await screen.findByRole("button", { name: /Replay envelope/ }));
    const inbox = await screen.findByRole("list", { name: "Inbox messages" });
    await waitFor(() => expect(within(inbox).getAllByText("Rejected")).toHaveLength(2));
    expect(within(inbox).getByText("SIGNATURE_INVALID")).toBeInTheDocument();
    expect(within(inbox).getByText("REPLAY_DETECTED")).toBeInTheDocument();

    await user.click(within(inbox).getAllByText("(not decrypted)")[0]);
    const reader = await screen.findByRole("region", { name: "Message reader" });
    expect(await within(reader).findByText(/no plaintext was released/)).toBeInTheDocument();
    expect(screen.queryByText("Account 12345678")).not.toBeInTheDocument();
  });

  it("has no detectable accessibility violations after a send", async () => {
    renderPage(<MailPage />);
    await compose("carol@lab.cipheriq.test", "Hold check", "x");
    await screen.findByText(/No silent downgrade/);
    expect((await axe(document.body.firstElementChild as HTMLElement)).violations).toEqual([]);
  });
});
