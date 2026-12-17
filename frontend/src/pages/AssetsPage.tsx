import { Network, Search, ShieldAlert } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import type { Schemas } from "@/api/client";
import { useAssets, useFindings, useSessions } from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge, toVerificationStatus } from "@/components/StatusBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime, humanize } from "@/lib/format";
import { useAuthStore } from "@/stores/authStore";

type Asset = Schemas["AssetSummary"];

export function AssetsPage() {
  const assets = useAssets();
  const navigate = useNavigate();
  const role = useAuthStore((s) => s.role);
  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState("");
  const [criticalityFilter, setCriticalityFilter] = useState("");
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);

  const searchId = useId();
  const kindId = useId();
  const critId = useId();

  const filteredItems = useMemo(() => {
    const items = assets.data?.items ?? [];
    const q = search.trim().toLowerCase();
    return items.filter((a) => {
      if (q && !a.hostname.toLowerCase().includes(q) && !a.id.toLowerCase().includes(q)) return false;
      if (kindFilter && a.kind !== kindFilter) return false;
      if (criticalityFilter && a.criticality !== criticalityFilter) return false;
      return true;
    });
  }, [assets.data, search, kindFilter, criticalityFilter]);

  return (
    <section className="space-y-6">
      <PageHeader
        title="Assets"
        description="Mail servers and endpoints known to this tenant, with criticality, confidentiality lifetime for HNDL urgency, and evidence drilldown."
      />

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Tenant asset inventory</CardTitle>
            <CardDescription>Filter by hostname, role kind, or criticality and inspect observed sessions &amp; findings.</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor={searchId} className="text-xs font-semibold text-[#475569]">
                Search hostname or ID
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#64748B]" aria-hidden="true" />
                <input
                  id={searchId}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter hostname..."
                  className="w-full rounded-full border border-[#CBD8EC] py-1.5 pl-8 pr-3 text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
                />
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor={kindId} className="text-xs font-semibold text-[#475569]">
                Asset kind
              </label>
              <select
                id={kindId}
                value={kindFilter}
                onChange={(e) => setKindFilter(e.target.value)}
                className="w-full rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 text-sm font-medium focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              >
                <option value="">All kinds</option>
                <option value="mail_server">Mail server</option>
                <option value="endpoint">Endpoint</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor={critId} className="text-xs font-semibold text-[#475569]">
                Criticality
              </label>
              <select
                id={critId}
                value={criticalityFilter}
                onChange={(e) => setCriticalityFilter(e.target.value)}
                className="w-full rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 text-sm font-medium focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              >
                <option value="">All levels</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <QueryState
            query={assets}
            resource="assets"
            isEmpty={(d) => d.items.length === 0}
            emptyMessage="No assets registered for this tenant."
          >
            {(d) => (
              <>
                {filteredItems.length === 0 ? (
                  <p className="text-sm text-[#475569]">No assets match the current filters.</p>
                ) : (
                  <Table aria-label="Tenant assets">
                    <TableHeader>
                      <TableRow>
                        <TableHead>Hostname</TableHead>
                        <TableHead>Kind</TableHead>
                        <TableHead>Criticality</TableHead>
                        <TableHead>Confidentiality lifetime</TableHead>
                        <TableHead>Registered</TableHead>
                        <TableHead>
                          <span className="sr-only">Actions</span>
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredItems.map((a) => (
                        <TableRow key={a.id} className={selectedAsset?.id === a.id ? "bg-[#F5F8FF]" : undefined}>
                          <TableCell className="font-medium">{a.hostname}</TableCell>
                          <TableCell>{humanize(a.kind)}</TableCell>
                          <TableCell>{humanize(a.criticality)}</TableCell>
                          <TableCell>{a.confidentiality_years} years</TableCell>
                          <TableCell className="text-xs">{formatDateTime(a.created_at)}</TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-2">
                              <Button
                                size="sm"
                                variant={selectedAsset?.id === a.id ? "default" : "secondary"}
                                onClick={() => setSelectedAsset((prev) => (prev?.id === a.id ? null : a))}
                                aria-label={`Inspect evidence for ${a.hostname}`}
                              >
                                Evidence
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() => navigate("/findings", { state: { assetId: a.id } })}
                                aria-label={`Findings for ${a.hostname}`}
                              >
                                Findings
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
                {d.truncated && <TruncationNotice shown={d.items.length} total={d.total} />}
              </>
            )}
          </QueryState>
        </CardContent>
      </Card>

      {selectedAsset && (
        <AssetDrilldownCard
          asset={selectedAsset}
          canReadSessions={role === "analyst"}
          onNavigate={navigate}
        />
      )}
    </section>
  );
}

function AssetDrilldownCard({
  asset,
  canReadSessions,
  onNavigate,
}: {
  asset: Asset;
  canReadSessions: boolean;
  onNavigate: ReturnType<typeof useNavigate>;
}) {
  const findings = useFindings({ asset_id: asset.id });
  const sessions = useSessions({ asset_id: asset.id }, { enabled: canReadSessions });

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Asset Evidence Drilldown — {asset.hostname}</CardTitle>
          <CardDescription>
            ID <span className="font-mono">{asset.id}</span> · Confidentiality horizon {asset.confidentiality_years} years
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => onNavigate("/graph")}
          >
            <Network className="h-3.5 w-3.5" aria-hidden="true" />
            Explore in GraphRAG
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => onNavigate("/findings", { state: { assetId: asset.id } })}
          >
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            All findings
          </Button>
        </div>
      </CardHeader>
      <CardContent className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-[#0B1A33]">Linked Findings</h3>
          <QueryState
            query={findings}
            resource="asset findings"
            skeletonRows={2}
            isEmpty={(d) => d.items.length === 0}
            emptyMessage="No findings linked to this asset."
          >
            {(d) => (
              <Table aria-label={`Findings for ${asset.hostname}`}>
                <TableHeader>
                  <TableRow>
                    <TableHead>Rule</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Visibility</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {d.items.map((f) => (
                    <TableRow key={f.id}>
                      <TableCell className="font-mono text-xs">{f.rule_id}</TableCell>
                      <TableCell>
                        <SeverityBadge severity={f.severity} />
                      </TableCell>
                      <TableCell className="text-xs">{humanize(f.status)}</TableCell>
                      <TableCell>
                        <StatusBadge status={toVerificationStatus(f.visibility)} />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </QueryState>
        </div>

        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-[#0B1A33]">Observed Network Sessions</h3>
          {!canReadSessions ? (
            <p className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3 text-xs text-[#475569]">
              Session metadata requires the <span className="font-semibold">analyst</span> role. Switch role to inspect session streams for {asset.hostname}.
            </p>
          ) : (
            <QueryState
              query={sessions}
              resource="asset sessions"
              skeletonRows={2}
              isEmpty={(d) => d.items.length === 0}
              emptyMessage="No network sessions observed for this asset."
            >
              {(d) => (
                <Table aria-label={`Sessions for ${asset.hostname}`}>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Protocol</TableHead>
                      <TableHead>Endpoint</TableHead>
                      <TableHead>Visibility</TableHead>
                      <TableHead>Observed</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {d.items.map((s) => (
                      <TableRow key={s.id}>
                        <TableCell className="font-mono text-xs">{s.protocol}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.dst_ip}:{s.dst_port}
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={toVerificationStatus(s.visibility)} />
                        </TableCell>
                        <TableCell className="text-xs">{formatDateTime(s.observed_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </QueryState>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
