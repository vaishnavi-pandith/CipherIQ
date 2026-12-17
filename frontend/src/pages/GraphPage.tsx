import { BookOpen, Expand, Play, RotateCcw } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import type { Schemas } from "@/api/client";
import { ApiError } from "@/api/errors";
import { useAssets, useFindings, useGraphQuery, useGraphTemplates, useKnowledgeSearch, useSessions } from "@/api/hooks";
import { CytoscapeGraph } from "@/components/graph/CytoscapeGraph";
import {
  DEFAULT_STYLE,
  EMPTY_GRAPH,
  EXPANSIONS,
  LABEL_STYLES,
  expansionParam,
  mergeGraph,
  nodeName,
  primaryLabel,
  type GraphState,
} from "@/components/graph/graphModel";
import { KeyValueList } from "@/components/KeyValueList";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { GRAPH_NODE_CAP } from "@/lib/constants";

type TemplateId = Schemas["GraphTemplateDescriptor"]["template_id"];

interface RouteState {
  templateId?: TemplateId;
  params?: Record<string, string>;
}

const ALGORITHM_SUGGESTIONS = ["X25519", "secp256r1", "ML-KEM-768", "ML-DSA-65", "RSA-2048"];
const DEFAULT_KNOWLEDGE_QUERY = "ML-KEM FIPS 203 migration from classical X25519 key exchange";

const inputClass =
  "w-full rounded-xl border border-[#CBD8EC] bg-[#F8FAFF] px-3 py-1.5 text-sm text-[#0B1A33] focus-visible:border-[#0A66FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]/30";

export function GraphPage() {
  const location = useLocation();
  const routeState = (location.state as RouteState | null) ?? {};
  const templates = useGraphTemplates();
  const graphQuery = useGraphQuery();

  const [templateId, setTemplateId] = useState<TemplateId | "">(routeState.templateId ?? "");
  const [params, setParams] = useState<Record<string, string>>(routeState.params ?? {});
  const [depth, setDepth] = useState(3);
  const [graph, setGraph] = useState<GraphState>(EMPTY_GRAPH);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [knowledgeQuery, setKnowledgeQuery] = useState(DEFAULT_KNOWLEDGE_QUERY);
  const [submittedKnowledge, setSubmittedKnowledge] = useState(DEFAULT_KNOWLEDGE_QUERY);
  const autoRan = useRef(false);

  const template = templates.data?.find((t) => t.template_id === templateId);

  useEffect(() => {
    // Default to the first template; keep the template chosen from route state.
    if (!templateId && templates.data?.length) setTemplateId(templates.data[0].template_id);
  }, [templates.data, templateId]);

  useEffect(() => {
    if (template) setDepth(template.default_max_depth ?? 3);
  }, [template]);

  const missingParams = (template?.required_params ?? []).filter((p) => !params[p]?.trim());

  const run = (mode: "replace" | "expand", body: Schemas["GraphQueryRequest"], focusId?: string) => {
    setNotice(null);
    graphQuery.mutate(body, {
      onSuccess: (res) => {
        if (mode === "replace") {
          const merged = mergeGraph(EMPTY_GRAPH, res, GRAPH_NODE_CAP);
          setGraph(merged.capped ? EMPTY_GRAPH : merged.graph);
          setSelectedId(null);
          if (merged.capped) setNotice(`Result exceeds the ${GRAPH_NODE_CAP}-node display cap; narrow the query.`);
          else if ((res.nodes ?? []).length === 0) setNotice("No graph paths matched for this tenant.");
          return;
        }
        setGraph((current) => {
          const merged = mergeGraph(current, res, GRAPH_NODE_CAP);
          if (merged.capped) setNotice(`Expansion stopped: the canvas is capped at ${GRAPH_NODE_CAP} nodes.`);
          else setNotice(merged.added === 0 ? "No new neighbours found." : `Added ${merged.added} node(s).`);
          return merged.graph;
        });
        if (focusId) setSelectedId(focusId);
      },
    });
  };

  const submit = () => {
    if (!templateId || missingParams.length) return;
    const clean = Object.fromEntries(
      (template?.required_params ?? []).map((p) => [p, params[p].trim()]),
    );
    run("replace", { template_id: templateId, params: clean, max_depth: depth });
  };

  useEffect(() => {
    // Deep link from Findings ("Explore evidence graph"): run once when the template is known.
    if (!autoRan.current && routeState.templateId && template && missingParams.length === 0) {
      autoRan.current = true;
      submit();
    }
  }, [template]);

  const selected = graph.nodes.find((n) => n.id === selectedId) ?? null;
  const expansion = selected ? EXPANSIONS[primaryLabel(selected)] : undefined;
  const expand = () => {
    if (!selected || !expansion) return;
    run(
      "expand",
      { template_id: expansion.templateId, params: { [expansion.param]: expansionParam(selected, expansion.param) }, max_depth: 1 },
      selected.id,
    );
  };

  const queryError = graphQuery.error instanceof ApiError ? graphQuery.error : null;
  const knowledge = useKnowledgeSearch(submittedKnowledge);

  return (
    <section className="space-y-6">
      <PageHeader
        title="GraphRAG Explorer"
        description="Bounded, tenant-scoped dependency paths from allowlisted templates (no free-form Cypher), with cited NIST/RFC sources. Depth is capped at 3."
      />

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Query</CardTitle>
            <CardDescription>{template?.description ?? "Choose a template."}</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <QueryState query={templates} resource="graph templates" skeletonRows={2}>
            {(list) => (
              <form
                className="flex flex-wrap items-end gap-4"
                onSubmit={(e) => {
                  e.preventDefault();
                  submit();
                }}
              >
                <LabeledField label="Template">
                  {(id) => (
                    <select
                      id={id}
                      value={templateId}
                      onChange={(e) => {
                        setTemplateId(e.target.value as TemplateId);
                        setParams({});
                      }}
                      className={inputClass}
                    >
                      {list.map((t) => (
                        <option key={t.template_id} value={t.template_id}>
                          {t.title}
                        </option>
                      ))}
                    </select>
                  )}
                </LabeledField>
                {(template?.required_params ?? []).map((p) => (
                  <ParamInput key={`${templateId}-${p}`} name={p} value={params[p] ?? ""} onChange={(v) => setParams((prev) => ({ ...prev, [p]: v }))} />
                ))}
                <LabeledField label="Max depth">
                  {(id) => (
                    <select id={id} value={depth} onChange={(e) => setDepth(Number(e.target.value))} className={inputClass}>
                      {[1, 2, 3].map((d) => (
                        <option key={d} value={d}>
                          {d}
                        </option>
                      ))}
                    </select>
                  )}
                </LabeledField>
                <Button type="submit" disabled={!templateId || missingParams.length > 0 || graphQuery.isPending}>
                  <Play className="h-4 w-4" aria-hidden="true" />
                  {graphQuery.isPending ? "Querying…" : "Run query"}
                </Button>
                {graph.nodes.length > 0 && (
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setGraph(EMPTY_GRAPH);
                      setSelectedId(null);
                      setNotice(null);
                    }}
                  >
                    <RotateCcw className="h-4 w-4" aria-hidden="true" /> Clear
                  </Button>
                )}
              </form>
            )}
          </QueryState>
          {template && (
            <p className="mt-3 font-mono text-xs text-[#64748B]">Path: {template.path_pattern}</p>
          )}
          {queryError && (
            <p role="alert" className="mt-3 text-sm font-medium text-rose-700">
              Query failed ({queryError.code}): {queryError.message}
              {queryError.requestId ? ` · request_id ${queryError.requestId}` : ""}
            </p>
          )}
          <p aria-live="polite" className="mt-2 text-sm font-medium text-[#475569]">
            {notice}
          </p>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <CardTitle>Exposure graph</CardTitle>
              <CardDescription>
                {graph.nodes.length} nodes · {graph.edges.length} edges (cap {GRAPH_NODE_CAP}). Select a node to inspect or expand one hop.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <Tabs defaultValue="graph">
              <TabsList aria-label="Graph views">
                <TabsTrigger value="graph">Graph</TabsTrigger>
                <TabsTrigger value="nodes">Nodes table</TabsTrigger>
                <TabsTrigger value="edges">Edges table</TabsTrigger>
              </TabsList>
              <TabsContent value="graph" forceMount className="data-[state=inactive]:hidden">
                <CytoscapeGraph graph={graph} selectedId={selectedId} onSelect={setSelectedId} />
                <Legend />
              </TabsContent>
              <TabsContent value="nodes">
                <NodesTable graph={graph} selectedId={selectedId} onSelect={setSelectedId} />
              </TabsContent>
              <TabsContent value="edges">
                <EdgesTable graph={graph} />
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Selected node</CardTitle>
              {selected && expansion && (
                <Button size="sm" variant="secondary" onClick={expand} disabled={graphQuery.isPending}>
                  <Expand className="h-3.5 w-3.5" aria-hidden="true" /> Expand 1 hop
                </Button>
              )}
            </CardHeader>
            <CardContent>
              {selected ? (
                <div className="space-y-3">
                  <div>
                    <div className="text-sm font-bold text-[#0B1A33]">{nodeName(selected)}</div>
                    <div className="text-xs font-medium text-[#64748B]">{(selected.labels ?? []).join(", ")}</div>
                  </div>
                  <KeyValueList data={selected.properties ?? {}} />
                  {!expansion && <p className="text-xs text-[#64748B]">This node type has no expansion template.</p>}
                </div>
              ) : (
                <p className="text-sm text-[#64748B]">No node selected.</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Evidence references</CardTitle>
            </CardHeader>
            <CardContent>
              {graph.evidenceRefs.length === 0 ? (
                <p className="text-sm text-[#64748B]">Run a query to collect evidence references.</p>
              ) : (
                <ul className="space-y-1">
                  {graph.evidenceRefs.map((ref) => (
                    <li key={ref} className="break-all font-mono text-xs text-[#334155]">
                      {ref}
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
            <CardTitle>Cited sources</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              setSubmittedKnowledge(knowledgeQuery);
            }}
          >
            <LabeledField label="Search the security knowledge base" className="min-w-[18rem] flex-1">
              {(id) => (
                <input id={id} value={knowledgeQuery} onChange={(e) => setKnowledgeQuery(e.target.value)} className={inputClass} minLength={2} maxLength={500} />
              )}
            </LabeledField>
            <Button type="submit" variant="secondary" disabled={knowledgeQuery.trim().length < 2}>
              Search
            </Button>
          </form>
          <QueryState query={knowledge} resource="citations" isEmpty={(d) => (d.citations ?? []).length === 0} emptyMessage="No cited sources matched.">
            {(res) => (
              <ol className="space-y-3">
                {(res.citations ?? []).map((c) => (
                  <li key={`${c.doc_id}-${c.section ?? ""}`} className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3.5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-sm font-semibold text-[#0B1A33]">{c.title}</span>
                      <span className="text-xs font-medium text-[#0A66FF]">relevance {c.score.toFixed(2)}</span>
                    </div>
                    <div className="text-xs font-medium text-[#64748B]">
                      {c.doc_id}
                      {c.section ? ` · ${c.section}` : ""}
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-[#334155]">{c.excerpt}</p>
                  </li>
                ))}
              </ol>
            )}
          </QueryState>
        </CardContent>
      </Card>
    </section>
  );
}

function LabeledField({ label, className, children }: { label: string; className?: string; children: (id: string) => React.ReactNode }) {
  const id = useId();
  return (
    <div className={`flex min-w-[12rem] flex-col gap-1 ${className ?? ""}`}>
      <label htmlFor={id} className="text-xs font-semibold text-[#475569]">
        {label}
      </label>
      {children(id)}
    </div>
  );
}

/** Param input with pickers from real tenant data where available, falling back to text entry. */
function ParamInput({ name, value, onChange }: { name: string; value: string; onChange: (v: string) => void }) {
  const assets = useAssets();
  const sessions = useSessions({}, { enabled: name === "session_id" });
  const findings = useFindings({}, { enabled: name === "finding_id" });
  const listId = useId();

  const options = useMemo((): { value: string; label: string }[] | null => {
    if (name === "asset_id" && assets.data) return assets.data.items.map((a) => ({ value: a.id, label: a.hostname }));
    if (name === "session_id" && sessions.data)
      return sessions.data.items.map((s) => ({ value: s.id, label: `${s.protocol} ${s.dst_ip}:${s.dst_port}` }));
    if (name === "finding_id" && findings.data)
      return findings.data.items.map((f) => ({ value: f.id, label: `${f.rule_id} (${f.severity})` }));
    return null;
  }, [name, assets.data, sessions.data, findings.data]);

  // Keep the control type stable while its picker data loads (no text box swapping into a select).
  const loading =
    (name === "asset_id" && assets.isPending) ||
    (name === "session_id" && sessions.isPending) ||
    (name === "finding_id" && findings.isPending);

  const label = name.replace(/_id$/, "").replace(/_/g, " ");
  return (
    <LabeledField label={label.charAt(0).toUpperCase() + label.slice(1)}>
      {(id) =>
        loading ? (
          <select id={id} disabled className={inputClass} aria-busy="true">
            <option>Loading…</option>
          </select>
        ) : options && options.length > 0 ? (
          <select id={id} value={value} onChange={(e) => onChange(e.target.value)} className={inputClass}>
            <option value="">Select…</option>
            {options.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        ) : (
          <>
            <input
              id={id}
              value={value}
              onChange={(e) => onChange(e.target.value)}
              list={name === "algorithm_id" ? listId : undefined}
              placeholder={name === "algorithm_id" ? "e.g. X25519" : "UUID"}
              className={inputClass}
            />
            {name === "algorithm_id" && (
              <datalist id={listId}>
                {ALGORITHM_SUGGESTIONS.map((a) => (
                  <option key={a} value={a} />
                ))}
              </datalist>
            )}
          </>
        )
      }
    </LabeledField>
  );
}

function Legend() {
  return (
    <ul aria-label="Node legend" className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs font-medium text-[#475569]">
      {Object.entries(LABEL_STYLES).map(([label, style]) => (
        <li key={label} className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: style.color }} />
          {label} ({style.legend.toLowerCase()})
        </li>
      ))}
    </ul>
  );
}

function NodesTable({ graph, selectedId, onSelect }: { graph: GraphState; selectedId: string | null; onSelect: (id: string) => void }) {
  if (graph.nodes.length === 0) return <p className="text-sm text-[#64748B]">No nodes yet. Run a query.</p>;
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Type</TableHead>
          <TableHead>ID</TableHead>
          <TableHead>
            <span className="sr-only">Select</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {graph.nodes.map((n) => {
          const style = LABEL_STYLES[primaryLabel(n)] ?? DEFAULT_STYLE;
          return (
            <TableRow key={n.id} className={selectedId === n.id ? "bg-[#EEF4FF]" : undefined}>
              <TableCell className="font-medium">{nodeName(n)}</TableCell>
              <TableCell>
                <span className="inline-flex items-center gap-1.5">
                  <span aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: style.color }} />
                  {primaryLabel(n)}
                </span>
              </TableCell>
              <TableCell className="break-all font-mono text-xs text-[#64748B]">{n.id}</TableCell>
              <TableCell>
                <Button size="sm" variant="secondary" onClick={() => onSelect(n.id)} aria-pressed={selectedId === n.id} aria-label={`Select ${nodeName(n)}`}>
                  Select
                </Button>
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

function EdgesTable({ graph }: { graph: GraphState }) {
  if (graph.edges.length === 0) return <p className="text-sm text-[#64748B]">No edges yet.</p>;
  const names = new Map(graph.nodes.map((n) => [n.id, nodeName(n)]));
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Source</TableHead>
          <TableHead>Relationship</TableHead>
          <TableHead>Target</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {graph.edges.map((e) => (
          <TableRow key={`${e.source}|${e.relationship}|${e.target}`}>
            <TableCell>{names.get(e.source) ?? e.source}</TableCell>
            <TableCell className="font-mono text-xs">{e.relationship}</TableCell>
            <TableCell>{names.get(e.target) ?? e.target}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
