import type { ReactNode } from "react";

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <div className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-[#0A66FF] via-[#095CF0] to-[#0044C9] px-7 py-6 text-white shadow-[0_14px_34px_-12px_rgba(10,102,255,0.45)]">
      {/* Geometric Cryptography X pixel blocks (purely decorative) */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-y-0 right-0 hidden sm:block">
        <div className="absolute right-8 top-4 h-10 w-10 rounded-md bg-white/95 shadow-sm" />
        <div className="absolute right-18 top-14 h-8 w-8 rounded-md bg-[#4CC9FF]" />
        <div className="absolute right-2 bottom-3 h-7 w-7 rounded-md bg-[#0B1A33]" />
        <div className="absolute right-28 top-3 h-6 w-6 rounded bg-white/20" />
        <div className="absolute right-16 bottom-2 h-5 w-5 rounded bg-white/15" />
      </div>

      <div className="relative flex flex-wrap items-start justify-between gap-4 sm:pr-36">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">{title}</h1>
          <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-blue-50">{description}</p>
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </div>
  );
}
