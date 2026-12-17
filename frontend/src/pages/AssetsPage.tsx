import { useNavigate } from "react-router-dom";
import { useAssets } from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime, humanize } from "@/lib/format";

export function AssetsPage() {
  const assets = useAssets();
  const navigate = useNavigate();
  return (
    <section className="space-y-6">
      <PageHeader title="Assets" description="Mail servers and endpoints known to this tenant, with criticality and confidentiality lifetime used for HNDL urgency." />
      <Card>
        <CardContent>
          <QueryState query={assets} resource="assets" isEmpty={(d) => d.items.length === 0} emptyMessage="No assets registered for this tenant.">
            {(d) => (
              <>
                <Table>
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
                    {d.items.map((a) => (
                      <TableRow key={a.id}>
                        <TableCell className="font-medium">{a.hostname}</TableCell>
                        <TableCell>{humanize(a.kind)}</TableCell>
                        <TableCell>{humanize(a.criticality)}</TableCell>
                        <TableCell>{a.confidentiality_years} years</TableCell>
                        <TableCell className="text-xs">{formatDateTime(a.created_at)}</TableCell>
                        <TableCell>
                          <Button size="sm" variant="secondary" onClick={() => navigate("/findings", { state: { assetId: a.id } })} aria-label={`Findings for ${a.hostname}`}>
                            Findings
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
    </section>
  );
}
