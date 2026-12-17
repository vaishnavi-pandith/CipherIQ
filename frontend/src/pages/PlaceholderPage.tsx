import { StatusBadge } from "@/components/StatusBadge";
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
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">{title}</h1>
          <p className="mt-1 text-sm text-slate-400">{description}</p>
        </div>
        <StatusBadge status="unknown" />
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-300">
        <div className="font-medium text-slate-100">Sprint 0 Contract Shell</div>
        <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div>
            <dt className="text-xs uppercase text-slate-400">Route</dt>
            <dd className="font-mono text-cyan-300">{route}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-400">Active Context</dt>
            <dd className="font-mono">
              {tenant} / {role}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-400">Data Source</dt>
            <dd>{useMocks ? "Typed Mock Fixtures" : "Live FastAPI Contract"}</dd>
          </div>
        </dl>
      </div>
    </section>
  );
}
