export function TruncationNotice({ shown, total }: { shown: number; total: number | null }) {
  return (
    <p role="note" className="mt-2 text-xs text-amber-300">
      Showing the first {shown}
      {total !== null ? ` of ${total}` : ""} rows. Narrow the filters to see the rest.
    </p>
  );
}
