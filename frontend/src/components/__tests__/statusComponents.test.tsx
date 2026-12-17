import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { QueryState } from "@/components/QueryState";
import { StatusBadge, type VerificationStatus } from "@/components/StatusBadge";
import { DEFAULT_UNKNOWN_REASON, UnknownField } from "@/components/UnknownField";
import { ApiError } from "@/api/errors";

const baseQuery = { isFetching: false, refetch: async () => ({}) as never };

describe("StatusBadge", () => {
  it.each<[VerificationStatus, string]>([
    ["verified", "Verified"],
    ["failed", "Failed"],
    ["partial", "Partial"],
    ["unknown", "Unknown"],
  ])("labels %s with text, not colour alone", async (status, label) => {
    const { container } = render(<StatusBadge status={status} />);
    expect(screen.getByText(label)).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });
});

describe("UnknownField", () => {
  it("renders null as an explicit Unknown with its reason", async () => {
    const { container } = render(<UnknownField value={null} reason="TLS 1.3 certificate is encrypted" />);
    expect(screen.getByText("Unknown")).toBeInTheDocument();
    expect(screen.getByText("TLS 1.3 certificate is encrypted")).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });

  it("uses a default reason when none is given", () => {
    render(<UnknownField value={undefined} />);
    expect(screen.getByText(DEFAULT_UNKNOWN_REASON)).toBeInTheDocument();
  });

  it("renders observed falsy values as values, not Unknown", () => {
    render(
      <>
        <span>
          <UnknownField value={0} />
        </span>
        <span>
          <UnknownField value={false} />
        </span>
      </>,
    );
    expect(screen.getByText("0")).toBeInTheDocument();
    expect(screen.getByText("No")).toBeInTheDocument();
    expect(screen.queryByText("Unknown")).not.toBeInTheDocument();
  });
});

describe("QueryState", () => {
  it("announces loading", () => {
    render(
      <QueryState query={{ ...baseQuery, data: undefined, error: null, isPending: true, isError: false }} resource="findings">
        {() => <div>data</div>}
      </QueryState>,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Loading findings");
  });

  it("explains RBAC denial with the request id", async () => {
    const error = new ApiError({ status: 403, code: "POLICY_DENIED", message: "Role 'viewer' is not authorized", requestId: "req-7" });
    const { container } = render(
      <QueryState query={{ ...baseQuery, data: undefined, error, isPending: false, isError: true }} resource="sessions">
        {() => <div>data</div>}
      </QueryState>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Access denied (POLICY_DENIED)");
    expect(screen.getByText("request_id: req-7")).toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });

  it("shows an empty state instead of a blank table", () => {
    render(
      <QueryState
        query={{ ...baseQuery, data: [] as string[], error: null, isPending: false, isError: false }}
        resource="findings"
        isEmpty={(d) => d.length === 0}
      >
        {() => <div>data</div>}
      </QueryState>,
    );
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
  });
});
