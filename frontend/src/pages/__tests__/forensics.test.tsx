import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { ForensicsPage } from "@/pages/ForensicsPage";
import { installTestMocks, renderPage, resetApp } from "@/test/render";

beforeAll(installTestMocks);
beforeEach(() => resetApp());

describe("/forensics", () => {
  it("lists captures with hashes and the session timeline", async () => {
    renderPage(<ForensicsPage />);
    expect(await screen.findByText("s01_tls13_classical_kex.pcapng")).toBeInTheDocument();
    expect(await screen.findAllByRole("button", { name: /^Inspect / })).toHaveLength(5);
  });

  it("filters the timeline by the selected capture", async () => {
    const user = userEvent.setup();
    renderPage(<ForensicsPage />);
    await user.click(await screen.findByRole("button", { name: "s02_smtp_plaintext.pcapng" }));
    expect(await screen.findByRole("button", { name: "Show all captures" })).toBeInTheDocument();
    const buttons = await screen.findAllByRole("button", { name: /^Inspect / });
    expect(buttons).toHaveLength(1);
    expect(buttons[0]).toHaveAccessibleName("Inspect SMTP session to 10.77.0.25:25");
  });

  it("labels unobservable TLS 1.3 certificate fields as Unknown and shows evidence", async () => {
    const user = userEvent.setup();
    renderPage(<ForensicsPage />);
    await user.click(await screen.findByRole("button", { name: "Inspect SMTP+STARTTLS session to 10.77.0.25:25" }));
    const dialog = await screen.findByRole("dialog", { name: "Session detail" });
    expect(await within(dialog).findByText("TLS 1.3")).toBeInTheDocument();
    expect(within(dialog).getByText("x25519")).toBeInTheDocument();
    // certificate_subject and certificate_chain_valid are null in S01 → explicit Unknown, never blank or "secure"
    expect(within(dialog).getAllByText("Unknown")).toHaveLength(2);
    expect(within(dialog).getByText(/#frame=9\(ServerHello\)/)).toBeInTheDocument();
    expect(await within(dialog).findByText("KEX_CLASSICAL")).toBeInTheDocument();
    expect(within(dialog).getByText("OBSERVABILITY_GAP")).toBeInTheDocument();
  });

  it("opens the session passed from another page via router state", async () => {
    renderPage(<ForensicsPage />, { state: { sessionId: "5e550000-0000-4000-8000-000000000002" } });
    const dialog = await screen.findByRole("dialog", { name: "Session detail" });
    expect(await within(dialog).findByText("MAIL_PLAINTEXT")).toBeInTheDocument();
  });

  it("rejects a non-capture file before upload", async () => {
    const user = userEvent.setup({ applyAccept: false });
    renderPage(<ForensicsPage />);
    await user.upload(screen.getByLabelText("Capture file"), new File(["hello"], "notes.txt", { type: "text/plain" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Unsupported file type");
    expect(screen.getByRole("button", { name: /Upload & ingest/ })).toBeDisabled();
  });

  it("shows RBAC denial for a viewer instead of an empty timeline", async () => {
    resetApp("tenant-a", "viewer");
    renderPage(<ForensicsPage />);
    // captures + sessions are both analyst-only
    await waitFor(() => expect(screen.getAllByText(/Access denied \(POLICY_DENIED\)/)).toHaveLength(2));
  });

  it("isolates tenants: tenant-b sees empty states", async () => {
    resetApp("tenant-b", "analyst");
    renderPage(<ForensicsPage />);
    expect(await screen.findByText("No captures uploaded for this tenant yet.")).toBeInTheDocument();
    expect(await screen.findByText("No sessions observed for this tenant yet.")).toBeInTheDocument();
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = renderPage(<ForensicsPage />);
    await screen.findAllByRole("button", { name: /^Inspect / });
    expect((await axe(container)).violations).toEqual([]);
  });
});
