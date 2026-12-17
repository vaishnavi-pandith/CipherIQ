import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { Card, CardContent } from "@/components/ui/card";
import { useAuthStore } from "@/stores/authStore";

interface PlaceholderPageProps {
  title: string;
  route: string;
  description: string;
}

export function PlaceholderPage({
  title,
  route,
  description,
}: PlaceholderPageProps) {
  const { tenant, role, useMocks } = useAuthStore();

  return (
    <section className="space-y-6">
      <PageHeader
        title={title}
        description={description}
        actions={<StatusBadge status="unknown" />}
      />

      <Card>
        <CardContent className="text-sm text-[#334155]">
          <div className="font-semibold text-[#0B1A33]">Sprint 0 Contract Shell</div>
          <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Route</dt>
              <dd className="font-mono text-[#0A66FF]">{route}</dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Active Context</dt>
              <dd className="font-mono text-[#0B1A33]">
                {tenant} / {role}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Data Source</dt>
              <dd>{useMocks ? "Typed Mock Fixtures" : "Live FastAPI Contract"}</dd>
            </div>
          </dl>
        </CardContent>
      </Card>
    </section>
  );
}
