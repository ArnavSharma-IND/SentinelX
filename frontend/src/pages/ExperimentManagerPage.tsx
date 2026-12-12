import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Check, ChevronLeft, ChevronRight, Copy, Download } from "lucide-react";
import { apiFetch } from "../services/api";
import {
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricDisplay,
  PageHeader,
  StatusPill,
} from "../components/ui";

const PAGE_SIZE = 15;

function CopyId({ value, short = 8 }: { value: string | null | undefined; short?: number }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="text-[var(--sx-muted)]">N/A</span>;
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        void navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1400);
      }}
      title={`Copy: ${value}`}
      className="inline-flex items-center gap-1 font-mono-tech text-[11px] text-[var(--sx-muted)] hover:text-[var(--sx-text)]"
    >
      <span>{value.slice(0, short)}</span>
      {copied ? <Check className="w-3 h-3 text-[var(--sx-low)]" /> : <Copy className="w-3 h-3" />}
    </button>
  );
}

export function ExperimentManagerPage() {
  const [auditVersion, setAuditVersion] = useState<"v2.4" | "v2.5">("v2.5");
  const [search, setSearch] = useState("");
  const [rqFilter, setRqFilter] = useState("");
  const [baselineFilter, setBaselineFilter] = useState("");
  const [schemaFilter, setSchemaFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [evalModeFilter, setEvalModeFilter] = useState("");
  const [page, setPage] = useState(0);

  const [selectedExpId, setSelectedExpId] = useState<string | null>(null);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [exportingId, setExportingId] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const {
    data: expData,
    isLoading: expLoading,
    error: expError,
    refetch: refetchExps,
  } = useQuery({
    queryKey: ["experiments"],
    queryFn: () => apiFetch<{ items: any[] }>("/experiments"),
  });

  const { data: compareData, isLoading: compLoading } = useQuery({
    queryKey: ["exp-mgr-compare", auditVersion],
    queryFn: () => apiFetch<{ comparison: any[] }>(`/experiments/compare?exclude_legacy=false&audit_version=${auditVersion}`),
  });

  const { data: expDetail, isLoading: detailLoading } = useQuery({
    queryKey: ["exp-detail", selectedExpId],
    queryFn: () => apiFetch<any>(`/experiments/${selectedExpId}`),
    enabled: Boolean(selectedExpId),
  });

  const { data: expResults } = useQuery({
    queryKey: ["exp-results", selectedExpId],
    queryFn: () => apiFetch<any>(`/experiments/${selectedExpId}/results`),
    enabled: Boolean(selectedExpId),
    retry: false,
  });

  const { data: runAudit, isLoading: runAuditLoading } = useQuery({
    queryKey: ["exp-mgr-run-audit", selectedRunId, auditVersion],
    queryFn: () => apiFetch<any>(`/experiments/runs/${selectedRunId}/audit?audit_version=${auditVersion}`),
    enabled: Boolean(selectedRunId),
  });

  const { data: runTraces } = useQuery({
    queryKey: ["exp-mgr-run-traces", selectedRunId, auditVersion],
    queryFn: () => apiFetch<any>(`/experiments/runs/${selectedRunId}/traces?limit=10&claim_limit=10&audit_version=${auditVersion}`),
    enabled: Boolean(selectedRunId),
  });

  const compareRuns = compareData?.comparison || [];
  const latestMetaByExpId = useMemo(() => {
    const map: Record<string, any> = {};
    for (const r of compareRuns) {
      if (!map[r.experiment_id]) map[r.experiment_id] = r;
    }
    return map;
  }, [compareRuns]);

  const experiments = expData?.items || [];
  const enriched = useMemo(
    () =>
      experiments.map((e) => {
        const meta = latestMetaByExpId[e.id];
        return {
          ...e,
          dataset_label: meta?.dataset_version || (meta?.dataset_id ? meta.dataset_id.slice(0, 8) : "N/A"),
          metric_schema_version: meta?.metric_schema_version || "N/A",
          evaluation_mode: meta?.evaluation_mode || "N/A",
          last_executed: meta?.started_at || meta?.completed_at || null,
          audit_status: meta?.audit_status || null,
          latest_run_id: meta?.run_id || null,
        };
      }),
    [experiments, latestMetaByExpId]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return enriched.filter((e) => {
      if (rqFilter && e.research_question !== rqFilter) return false;
      if (baselineFilter && e.baseline_mode !== baselineFilter) return false;
      if (schemaFilter && e.metric_schema_version !== schemaFilter) return false;
      if (statusFilter && e.latest_status !== statusFilter) return false;
      if (evalModeFilter && e.evaluation_mode !== evalModeFilter) return false;
      if (!q) return true;
      return (e.name || "").toLowerCase().includes(q) || (e.id || "").toLowerCase().includes(q);
    });
  }, [enriched, search, rqFilter, baselineFilter, schemaFilter, statusFilter, evalModeFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const paged = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  const totalRunCount = experiments.reduce((acc, e) => acc + (Number(e.run_count) || 0), 0);
  const verifiedRunsCount = compareRuns.filter((r) => r.audit_status === "verified").length;

  const clearFilters = () => {
    setSearch("");
    setRqFilter("");
    setBaselineFilter("");
    setSchemaFilter("");
    setStatusFilter("");
    setEvalModeFilter("");
    setPage(0);
  };

  const handleExport = async (expId: string, expName: string) => {
    setExportError(null);
    setExportingId(expId);
    try {
      const csvText = await apiFetch<string>(`/experiments/${expId}/export`);
      const slug = (expName || "experiment").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
      const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinelx_${slug}_${expId.slice(0, 8)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : "CSV export failed");
    } finally {
      setExportingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Experiment Manager"
        subtitle="Manage, inspect and export research experiments, benchmark executions and their reproducibility records."
        actions={
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="flex items-center gap-1.5 text-[var(--sx-muted)]">
              Audit Ruleset:
              <select
                value={auditVersion}
                onChange={(e) => setAuditVersion(e.target.value as "v2.4" | "v2.5")}
                aria-label="Audit Ruleset"
                className="px-2.5 py-1 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] font-mono-tech text-[11px]"
              >
                <option value="v2.5">v2.5 (Isolated A1)</option>
                <option value="v2.4">v2.4 (Legacy B4)</option>
              </select>
            </label>
            <Link
              to="/research"
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-[var(--sx-border)] text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)]"
            >
              <span>Open Research Lab</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        }
      />

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        <MetricDisplay
          label="Experiments (Retrieved)"
          value={expData ? experiments.length : "N/A"}
          sublabel={experiments.length >= 50 ? "API limit 50 reached" : undefined}
        />
        <MetricDisplay label="Runs (Across Retrieved)" value={expData ? totalRunCount : "N/A"} />
        <MetricDisplay
          label="Completed Runs (Compare)"
          value={compareData ? compareRuns.length : "N/A"}
          sublabel={compareRuns.length >= 25 ? "Top 25 runs (API cap)" : undefined}
        />
        <MetricDisplay label={`Verified Runs (${auditVersion})`} value={compareData ? verifiedRunsCount : "N/A"} />
      </div>

      {/* Search & Filter Toolbar */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3 text-xs">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5">
          <input
            type="search"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            placeholder="Search name or ID..."
            className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          />
          <select
            value={rqFilter}
            onChange={(e) => {
              setRqFilter(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by Research Question"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All RQs</option>
            <option value="RQ1">RQ1</option>
            <option value="RQ2">RQ2</option>
            <option value="RQ3">RQ3</option>
            <option value="RQ4">RQ4</option>
          </select>
          <select
            value={baselineFilter}
            onChange={(e) => {
              setBaselineFilter(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by Baseline"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Baselines</option>
            <option value="B1">B1</option>
            <option value="B2">B2</option>
            <option value="B3">B3</option>
            <option value="B4">B4</option>
            <option value="P1">P1</option>
          </select>
          <select
            value={schemaFilter}
            onChange={(e) => {
              setSchemaFilter(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by Schema"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Schemas</option>
            <option value="v2.4">v2.4</option>
            <option value="v2.3">v2.3</option>
            <option value="v2.2">v2.2</option>
            <option value="legacy_v1">legacy_v1</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by Status"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Statuses</option>
            <option value="completed">completed</option>
            <option value="not_run">not_run</option>
            <option value="failed">failed</option>
          </select>
          <select
            value={evalModeFilter}
            onChange={(e) => {
              setEvalModeFilter(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by Evaluation Mode"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Eval Modes</option>
            <option value="offline_deterministic_proxy">offline_deterministic_proxy</option>
          </select>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--sx-muted)]">
          <span>
            Showing {filtered.length} of {experiments.length} retrieved experiments (client-side filter over latest 50)
          </span>
          <button type="button" onClick={clearFilters} className="underline hover:text-[var(--sx-text)]">
            Clear Filters
          </button>
        </div>
      </div>

      {exportError && <ErrorState title="CSV Export Failed" message={exportError} />}

      {expLoading || compLoading ? (
        <LoadingState message="Loading experiment registry..." />
      ) : expError ? (
        <ErrorState
          title="Failed to load experiments"
          message={expError instanceof Error ? expError.message : "Experiments API unavailable"}
          onRetry={() => void refetchExps()}
        />
      ) : paged.length === 0 ? (
        <EmptyState title="No matching experiments" description="Clear filters or create an experiment in Research Lab." />
      ) : (
        <>
          <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                  <th className="px-3.5 py-2.5">Experiment</th>
                  <th className="px-3.5 py-2.5">RQ</th>
                  <th className="px-3.5 py-2.5">Baseline</th>
                  <th className="px-3.5 py-2.5">Dataset</th>
                  <th className="px-3.5 py-2.5">Schema</th>
                  <th className="px-3.5 py-2.5">Eval Mode</th>
                  <th className="px-3.5 py-2.5">Runs</th>
                  <th className="px-3.5 py-2.5">Last Executed</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5">Actions</th>
                </tr>
              </thead>
              <tbody>
                {paged.map((e) => (
                  <tr
                    key={e.id}
                    onClick={() => setSelectedExpId(e.id)}
                    className="border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)]"
                  >
                    <td className="px-3.5 py-2.5">
                      <div className="font-medium text-[var(--sx-text)]">{e.name}</div>
                      <CopyId value={e.id} />
                    </td>
                    <td className="px-3.5 py-2.5 font-mono-tech">{e.research_question || "N/A"}</td>
                    <td className="px-3.5 py-2.5">
                      <StatusPill label={e.baseline_mode || "N/A"} tone="accent" />
                    </td>
                    <td className="px-3.5 py-2.5 font-mono-tech text-[11px] text-[var(--sx-muted)]">{e.dataset_label}</td>
                    <td className="px-3.5 py-2.5 font-mono-tech text-[11px]">{e.metric_schema_version}</td>
                    <td className="px-3.5 py-2.5 text-[11px] text-[var(--sx-muted)]">
                      {e.evaluation_mode === "offline_deterministic_proxy" ? "offline_proxy" : e.evaluation_mode}
                    </td>
                    <td className="px-3.5 py-2.5 tabular-nums">{e.run_count}</td>
                    <td className="px-3.5 py-2.5 text-[11px] text-[var(--sx-muted)] whitespace-nowrap">
                      {e.last_executed ? new Date(e.last_executed).toLocaleString() : new Date(e.created_at).toLocaleString()}
                    </td>
                    <td className="px-3.5 py-2.5">
                      <StatusPill
                        label={e.latest_status}
                        tone={e.latest_status === "completed" ? "low" : e.latest_status === "failed" ? "critical" : "neutral"}
                      />
                    </td>
                    <td className="px-3.5 py-2.5 whitespace-nowrap space-x-2" onClick={(ev) => ev.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => setSelectedExpId(e.id)}
                        className="text-[var(--sx-accent)] hover:underline font-medium"
                      >
                        Inspect
                      </button>
                      <button
                        type="button"
                        disabled={exportingId === e.id || e.run_count === 0}
                        onClick={() => void handleExport(e.id, e.name)}
                        className="inline-flex items-center gap-1 text-[var(--sx-muted)] hover:text-[var(--sx-text)] disabled:opacity-40"
                      >
                        <Download className="w-3 h-3" />
                        <span>{exportingId === e.id ? "..." : "CSV"}</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-xs text-[var(--sx-muted)]">
            <span>
              Page {page + 1} of {totalPages}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="inline-flex items-center gap-1 px-3 py-1 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] disabled:opacity-40"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </button>
              <button
                type="button"
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="inline-flex items-center gap-1 px-3 py-1 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] disabled:opacity-40"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </>
      )}

      {/* Experiment Details Drawer */}
      <Drawer open={Boolean(selectedExpId)} onClose={() => setSelectedExpId(null)} title="Experiment Details">
        {detailLoading || !expDetail ? (
          <LoadingState message="Loading experiment metadata..." />
        ) : (
          <div className="space-y-5 text-xs">
            <div className="space-y-1.5">
              <div className="font-editorial text-base text-[var(--sx-text)]">{expDetail.name}</div>
              <div className="flex flex-wrap items-center gap-2">
                <CopyId value={expDetail.id} short={12} />
                <StatusPill label={expDetail.research_question} tone="accent" />
                {expDetail.configuration?.baseline_mode && (
                  <StatusPill label={expDetail.configuration.baseline_mode} tone="neutral" />
                )}
              </div>
              {expDetail.description && <p className="text-[var(--sx-muted)] pt-1">{expDetail.description}</p>}
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Execution Configuration</div>
              <pre className="font-mono-tech text-[11px] overflow-x-auto">
                {JSON.stringify(expDetail.configuration || {}, null, 2)}
              </pre>
            </div>

            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">
                Execution History ({(expDetail.runs || []).length} runs)
              </div>
              {!(expDetail.runs || []).length ? (
                <div className="text-[var(--sx-muted)]">No runs executed for this experiment.</div>
              ) : (
                <ul className="divide-y divide-[var(--sx-border-subtle)] border border-[var(--sx-border-subtle)] rounded">
                  {expDetail.runs.map((r: any) => (
                    <li key={r.id} className="p-2.5 flex items-center justify-between gap-2">
                      <div>
                        <div className="font-mono-tech text-[11px] text-[var(--sx-text)]">{r.id.slice(0, 12)}</div>
                        <div className="text-[10px] text-[var(--sx-muted)]">
                          {r.started_at ? new Date(r.started_at).toLocaleString() : "N/A"} &bull; v{r.software_version || "N/A"}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <StatusPill label={r.status} tone={r.status === "completed" ? "low" : "neutral"} />
                        <button
                          type="button"
                          onClick={() => setSelectedRunId(r.id)}
                          className="text-[var(--sx-accent)] hover:underline font-medium"
                        >
                          Inspect Run
                        </button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {expResults?.metrics && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Latest Run Metrics</span>
                  <StatusPill label={expResults.evaluation_mode || "offline"} tone="neutral" />
                </div>
                <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-2.5 max-h-56 overflow-y-auto space-y-1">
                  {expResults.metrics.map((m: any) => (
                    <div key={m.name} className="flex items-center justify-between gap-2 font-mono-tech text-[11px]">
                      <span className="text-[var(--sx-muted)] truncate">{m.name}</span>
                      <span className="text-[var(--sx-text)] tabular-nums">
                        {m.is_applicable === false || m.value === null ? "N/A" : m.value}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="pt-2 border-t border-[var(--sx-border-subtle)] flex items-center justify-between gap-2">
              <button
                type="button"
                disabled={exportingId === expDetail.id || !(expDetail.runs || []).length}
                onClick={() => void handleExport(expDetail.id, expDetail.name)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[var(--sx-accent)] text-white font-medium disabled:opacity-40"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export CSV</span>
              </button>
              <Link to="/research" className="text-[var(--sx-accent)] hover:underline">
                Open Research Lab &rarr;
              </Link>
            </div>
          </div>
        )}
      </Drawer>

      {/* Run Inspection Drawer */}
      <Drawer open={Boolean(selectedRunId)} onClose={() => setSelectedRunId(null)} title={`Run Inspection (${auditVersion})`}>
        {runAuditLoading || !runAudit ? (
          <LoadingState message="Auditing run manifest & anchors..." />
        ) : (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-2.5">
              <MetricDisplay label={`Audit (${auditVersion})`} value={runAudit.audit_status} />
              <MetricDisplay label="External Anchor" value={runAudit.anchor_verified ? "Verified" : "Unverified"} />
              <MetricDisplay label="Scenarios" value={runAudit.scenario_count ?? "N/A"} />
              <MetricDisplay label="Claims / Snapshots" value={`${runAudit.claim_count ?? 0} / ${runAudit.evidence_snapshot_count ?? 0}`} />
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1.5 font-mono-tech text-[11px]">
              <div>
                <span className="text-[var(--sx-muted)]">Run ID: </span>
                <span className="break-all">{runAudit.run_id}</span>
              </div>
              <div>
                <span className="text-[var(--sx-muted)]">Run Merkle Root: </span>
                <span className="break-all">{runAudit.run_merkle_root || "N/A"}</span>
              </div>
              <div>
                <span className="text-[var(--sx-muted)]">Artifact SHA-256: </span>
                <span className="break-all">{runTraces?.artifact?.sha256_hash || "N/A"}</span>
              </div>
              <div>
                <span className="text-[var(--sx-muted)]">Anchored At: </span>
                <span>{runAudit.anchored_at || "N/A"}</span>
              </div>
            </div>

            {runAudit.mismatches?.length > 0 && (
              <div className="rounded border border-[var(--sx-critical)] p-3 space-y-1">
                <div className="font-medium text-[var(--sx-critical)]">Audit Mismatches ({runAudit.mismatches.length})</div>
                <pre className="font-mono-tech text-[11px] overflow-x-auto">
                  {JSON.stringify(runAudit.mismatches, null, 2)}
                </pre>
              </div>
            )}

            {runTraces?.manifest && (
              <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Run Manifest</div>
                <pre className="font-mono-tech text-[11px] overflow-x-auto max-h-56">
                  {JSON.stringify(runTraces.manifest, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
