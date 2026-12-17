export function TruncationNotice({ shown, total }: { shown: number; total: number | null }) {
  return (
    <p role="note" className="mt-3 inline-block rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-900">
      Showing the first {shown}
      {total !== null ? ` of ${total}` : ""} rows. Narrow the filters to see the rest.
    </p>
  );
}
