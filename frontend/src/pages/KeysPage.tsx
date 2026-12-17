import { PauseCircle, Search } from "lucide-react";
import { useId, useState } from "react";
import type { Schemas } from "@/api/client";
import { ApiError } from "@/api/errors";
import { useIdentities, useKeyLookup } from "@/api/hooks";
import { HashText } from "@/components/HashText";
import { KeyValueList } from "@/components/KeyValueList";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { StatusBadge } from "@/components/StatusBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Sheet } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime, humanize } from "@/lib/format";

type Identity = Schemas["IdentityPublicBundleResponse"];

const inputClass =
  "rounded-xl border border-[#CBD8EC] bg-[#F8FAFF] px-3 py-1.5 text-sm text-[#0B1A33] focus-visible:border-[#0A66FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]/30";

export function KeyStatusBadge({ status }: { status: string }) {
  if (status === "active") return <StatusBadge status="verified" label="Active" />;
  if (status === "revoked") return <StatusBadge status="failed" label="Revoked" />;
  return <StatusBadge status="unknown" label={humanize(status)} />;
}

export function KeysPage() {
  const statusId = useId();
  const emailId = useId();
  const [status, setStatus] = useState("");
  const [email, setEmail] = useState("");
  const [open, setOpen] = useState<Identity | null>(null);
  const identities = useIdentities({ status: status || undefined, email: email.trim().length >= 2 ? email.trim() : undefined });

  return (
    <section className="space-y-6">
      <PageHeader
        title="Key Directory"
        description="Public hybrid PQC bundles (ML-KEM-768 + X25519, ML-DSA-65), fingerprints, rotation epochs and revocation state. Private keys never leave the local endpoints."
      />
      <RecipientLookup />
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Enrolled identities</CardTitle>
            <CardDescription>Enrollment, rotation and revocation run from the local endpoints with proof of possession (Sprint 2).</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-4">
            <div className="flex flex-col gap-1">
              <label htmlFor={statusId} className="text-xs font-semibold text-[#475569]">Status</label>
              <select id={statusId} value={status} onChange={(e) => setStatus(e.target.value)} className={inputClass}>
                <option value="">All</option>
                <option value="active">Active</option>
                <option value="revoked">Revoked</option>
              </select>
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor={emailId} className="text-xs font-semibold text-[#475569]">Email starts with</label>
              <input id={emailId} value={email} onChange={(e) => setEmail(e.target.value)} className={inputClass} placeholder="alice@" />
            </div>
          </div>
          <QueryState query={identities} resource="identities" isEmpty={(d) => d.items.length === 0} emptyMessage="No identities match for this tenant.">
            {(d) => (
              <>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Email</TableHead>
                      <TableHead>Profile</TableHead>
                      <TableHead>Fingerprint</TableHead>
                      <TableHead>Epoch</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead><span className="sr-only">Actions</span></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {d.items.map((i) => (
                      <TableRow key={i.id}>
                        <TableCell>{i.email}</TableCell>
                        <TableCell className="font-mono text-xs">{i.profile}</TableCell>
                        <TableCell><HashText value={i.fingerprint} chars={18} label={`fingerprint of ${i.email}`} /></TableCell>
                        <TableCell>{i.key_epoch}</TableCell>
                        <TableCell><KeyStatusBadge status={i.status} /></TableCell>
                        <TableCell>
                          <Button size="sm" variant="secondary" onClick={() => setOpen(i)} aria-label={`Public bundle for ${i.email}`}>
                            Public bundle
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {d.truncated && <TruncationNotice shown={d.items.length} total={d.total} />}
              </>
            )}
          </QueryState>
        </CardContent>
      </Card>

      <Sheet open={Boolean(open)} onOpenChange={(o) => !o && setOpen(null)} title={open?.email ?? "Identity"} description="Public key material only.">
        {open && (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <KeyStatusBadge status={open.status} />
              <span className="text-[#64748B]">epoch {open.key_epoch} · enrolled {formatDateTime(open.created_at)}</span>
            </div>
            <KeyValueList data={open.public_bundle} />
          </div>
        )}
      </Sheet>
    </section>
  );
}

/** Resolve a recipient exactly as an endpoint would before sending: no active key means fail closed. */
function RecipientLookup() {
  const inputId = useId();
  const [value, setValue] = useState("");
  const [submitted, setSubmitted] = useState<string | null>(null);
  const lookup = useKeyLookup(submitted);
  const err = lookup.error instanceof ApiError ? lookup.error : null;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Recipient key lookup</CardTitle>
          <CardDescription>What a sending endpoint sees when it resolves a recipient&apos;s active public bundle.</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (value.trim()) setSubmitted(value.trim());
          }}
        >
          <div className="flex flex-col gap-1">
            <label htmlFor={inputId} className="text-xs font-semibold text-[#475569]">Recipient email</label>
            <input id={inputId} type="email" value={value} onChange={(e) => setValue(e.target.value)} className={`${inputClass} w-72`} placeholder="bob@lab.cipheriq.test" />
          </div>
          <Button type="submit" variant="secondary" disabled={!value.trim()}>
            <Search className="h-4 w-4" aria-hidden="true" /> Resolve
          </Button>
        </form>
        <div aria-live="polite">
          {lookup.isFetching && <p className="text-sm text-[#64748B]">Resolving…</p>}
          {lookup.data && (
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <KeyStatusBadge status={lookup.data.status} />
              <span className="font-medium text-[#0B1A33]">{lookup.data.email}</span>
              <HashText value={lookup.data.fingerprint} chars={18} label="fingerprint" />
              <span className="text-[#64748B]">epoch {lookup.data.key_epoch}</span>
            </div>
          )}
          {err?.isNotFound && (
            <div role="alert" className="flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-sm text-amber-950">
              <PauseCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
              <span>
                No active key for <strong>{submitted}</strong> (revoked or never enrolled). Mail that requires PQC to this recipient is <strong>held</strong>. It is never silently downgraded.
              </span>
            </div>
          )}
          {err && !err.isNotFound && (
            <p role="alert" className="text-sm font-medium text-rose-700">
              Lookup failed ({err.code}): {err.message}
            </p>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
