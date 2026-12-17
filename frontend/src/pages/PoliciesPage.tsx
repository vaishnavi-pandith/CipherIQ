import { usePolicies } from "@/api/hooks";
import { KeyValueList } from "@/components/KeyValueList";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { StatusBadge } from "@/components/StatusBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime, humanize } from "@/lib/format";

function PolicyStatusBadge({ status }: { status: string }) {
  if (status === "active") return <StatusBadge status="verified" label="Active" />;
  if (status === "draft") return <StatusBadge status="partial" label="Draft (not enforced)" />;
  if (status === "retired" || status === "superseded") return <StatusBadge status="not_applicable" label={humanize(status)} />;
  return <StatusBadge status="unknown" label={humanize(status)} />;
}

export function PoliciesPage() {
  const policies = usePolicies();
  return (
    <section className="space-y-6">
      <PageHeader
        title="Policies"
        description="Versioned security policies. Evaluation is deny-wins and fail-closed; endpoints enforce signed policy snapshots. Creating and activating policies requires an admin and approval (Sprint 2)."
      />
      <QueryState query={policies} resource="policies" isEmpty={(d) => d.items.length === 0} emptyMessage="No policies defined for this tenant.">
        {(d) => (
          <div className="space-y-4">
            {d.items.map((p) => (
              <Card key={p.id}>
                <CardHeader>
                  <div>
                    <CardTitle>{p.name}</CardTitle>
                    <CardDescription>
                      Subject: {humanize(p.subject)} · version {p.version} · created {formatDateTime(p.created_at)}
                    </CardDescription>
                  </div>
                  <PolicyStatusBadge status={p.status} />
                </CardHeader>
                <CardContent>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-[#64748B]">Conditions</h3>
                  <KeyValueList data={p.conditions ?? {}} />
                </CardContent>
              </Card>
            ))}
            {d.truncated && <TruncationNotice shown={d.items.length} total={d.total} />}
          </div>
        )}
      </QueryState>
    </section>
  );
}
