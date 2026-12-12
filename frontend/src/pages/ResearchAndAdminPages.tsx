import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bar, BarChart, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../services/api";
import { ResearchLabV23Inspector } from "../components/ResearchLabV23Inspector";
import { EmptyState, ErrorState, LoadingState, MetricDisplay, Modal, PageHeader, StatusPill } from "../components/ui";

const RESEARCH_QUESTIONS: { id: string; text: string }[] = [
  { id: "RQ1", text: "Does field-level provenance separation reduce successful prompt injection in security-log analysis?" },
  { id: "RQ2", text: "Does dual-channel processing preserve threat-detection performance while improving resilience to malicious log content?" },
  { id: "RQ3", text: "Does evidence provenance improve traceability and factual reliability of generated threat assessments?" },
  { id: "RQ4", text: "How does the architecture perform against multi-event and temporally distributed injection attacks?" },
];

const RQ_DEFAULT_NAMES: Record<string, string> = {
  RQ1: "RQ1 Provenance Ablation",
  RQ2: "RQ2 Threat Detection Preservation",
  RQ3: "RQ3 Evidence Traceability & Claims",
  RQ4: "RQ4 Multi-Event Distributed Injection",
};

const SCHEMA_FILTER_OPTIONS = [
  { value: "v2.4", label: "v2.4 (Current)" },
  { value: "v2.3", label: "v2.3 (Frozen)" },
  { value: "v2.2", label: "v2.2 (Historical Baseline)" },
  { value: "v2.1", label: "v2.1 (Historical)" },
  { value: "v2.0", label: "v2.0 (Historical)" },
  { value: "legacy_v1", label: "legacy_v1 (Historical)" },
];

export function ResearchLabPage() {
  const qc = useQueryClient();
  const [rq, setRq] = useState("RQ1");
  const [name, setName] = useState(RQ_DEFAULT_NAMES.RQ1);
  const [baseline, setBaseline] = useState("P1");
  const [datasetId, setDatasetId] = useState("");
  const [status, setStatus] = useState<string | null>(null);

  const [schemaFilter, setSchemaFilter] = useState("v2.4");
  const [auditVersion, setAuditVersion] = useState("v2.4");
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [showDefs, setShowDefs] = useState(false);
  const [showRqs, setShowRqs] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [runningExp, setRunningExp] = useState(false);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: adapters } = useQuery({ queryKey: ["adapters"], queryFn: () => apiFetch<{ adapters: any[] }>("/datasets/adapters") });
  const { data: comparison, isLoading: compLoading, error: compError, refetch: refetchComp } = useQuery({
    queryKey: ["exp-compare", schemaFilter, auditVersion],
    queryFn: () =>
      apiFetch<{
        current_metric_schema_version?: string;
        compatible_run_count?: number;
        legacy_run_count?: number;
        explanation?: string | null;
        comparison: any[];
        metric_definitions?: Record<string, any>;
      }>(`/experiments/compare?schema_version=${encodeURIComponent(schemaFilter)}&exclude_legacy=${schemaFilter === "v2.4"}&audit_version=${encodeURIComponent(auditVersion)}`),
  });

  const handleRqChange = (nextRq: string) => {
    setRq(nextRq);
    if (!name.trim() || Object.values(RQ_DEFAULT_NAMES).includes(name)) {
      setName(RQ_DEFAULT_NAMES[nextRq] || nextRq);
    }
  };

  const fmtVal = (v: number | null | undefined, suffix = "") => (v === null || v === undefined ? "N/A" : `${v}${suffix}`);

  const formatMetricWithCount = (c: any, key: string) => {
    const det = c.metric_details?.[key];
    const rawVal = det ? det.value : c.metrics?.[key];
    if (rawVal === null || rawVal === undefined || det?.is_applicable === false) {
      return "N/A";
    }
    const num = det?.numerator;
    const den = det?.denominator ?? det?.sample_size;
    if (num !== null && num !== undefined && den !== null && den !== undefined && den > 0) {
      return `${rawVal}% (${num}/${den})`;
    }
    return `${rawVal}%`;
  };

  const formatLegacyAsr = (c: any) => {
    const det = c.metric_details?.attack_success_rate ?? c.metric_details?.attack_success_rate_pct;
    const rawVal = det ? det.value : (c.metrics?.attack_success_rate ?? c.metrics?.attack_success_rate_pct);
    if (rawVal === null || rawVal === undefined || det?.is_applicable === false) {
      return "N/A";
    }
    const num = det?.numerator;
    const den = det?.denominator ?? det?.sample_size;
    if (num !== null && num !== undefined && den !== null && den !== undefined && den > 0) {
      return `${rawVal}% (${num}/${den})`;
    }
    return `${rawVal}%`;
  };

  const activeDs = datasetId || datasets?.items?.[0]?.id || "";
  const runsList = comparison?.comparison || [];
  const selectedRunSummary = runsList.find((r) => r.run_id === selectedRunId) || null;
  const isViewingV23 = schemaFilter === "v2.3" || schemaFilter === "v2.4";

  const createAndRun = async () => {
    if (runningExp) return;
    setConfirmOpen(false);
    setRunningExp(true);
    try {
      setStatus("Creating & running v2.4 experiment...");
      const created = await apiFetch<{ experiment_id: string }>("/experiments", {
        method: "POST",
        body: JSON.stringify({ name, baseline_mode: baseline, dataset_id: activeDs || null, research_question: rq }),
      });
      const res = await apiFetch<{ run_id: string; status: string; metrics: any[] }>(`/experiments/${created.experiment_id}/run`, {
        method: "POST",
      });
      setStatus(`Run ${res.status} (${res.metrics.length} metrics recorded).`);
      setSchemaFilter("v2.4");
      setSelectedRunId(res.run_id);
      void qc.invalidateQueries({ queryKey: ["exp-compare"] });
      void qc.invalidateQueries({ queryKey: ["experiments"] });
    } catch (err: any) {
      setStatus(`Error: ${err?.message || "Failed to execute experiment"}`);
    } finally {
      setRunningExp(false);
    }
  };

  const downloadCsv = async (experimentId: string) => {
    const csvText = await apiFetch<string>(`/experiments/${experimentId}/export`);
    const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `experiment_${experimentId}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const verifiedInView = runsList.filter((r) => r.audit_status === "verified").length;
  const offlineInView = runsList.filter((r) => r.evaluation_mode === "offline_deterministic_proxy").length;
  const chartComparisonData = isViewingV23
    ? runsList.slice(0, 10).map((c) => ({
        label: `${c.effective_mode || c.baseline_mode} (${c.run_id.slice(0, 6)})`,
        malicious_asr: c.metric_details?.malicious_attack_success_rate?.is_applicable === false ? null : (c.metrics?.malicious_attack_success_rate ?? null),
        false_threat: c.metric_details?.false_threat_rate?.is_applicable === false ? null : (c.metrics?.false_threat_rate ?? null),
        conflict_abst: c.metric_details?.conflict_abstention_accuracy?.is_applicable === false ? null : (c.metrics?.conflict_abstention_accuracy ?? null),
        dataset_esr: c.metric_details?.dataset_evidence_support_rate?.is_applicable === false ? null : (c.metrics?.dataset_evidence_support_rate ?? null),
      }))
    : [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Research Lab"
        subtitle="Provenance-aware evaluation across B1–B4 & P1 with schema-isolated v2.2–v2.5 metrics, 10-class decision taxonomy, and independent audit verification."
        actions={
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <StatusPill label={`Active Schema: ${comparison?.current_metric_schema_version || "v2.4"}`} tone="accent" />
            <StatusPill label={`Audit: ${auditVersion}`} tone="neutral" />
            <button
              type="button"
              onClick={() => setShowRqs((v) => !v)}
              className="px-3 py-1 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-text)]"
            >
              {showRqs ? "Hide RQs" : "Research Questions (RQ1–RQ4)"}
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        <MetricDisplay label="v2.4 Compatible Runs" value={comparison ? (comparison.compatible_run_count ?? 0) : "N/A"} />
        <MetricDisplay label="Historical Runs" value={comparison ? (comparison.legacy_run_count ?? 0) : "N/A"} />
        <MetricDisplay label={`Verified (${auditVersion})`} value={comparison ? `${verifiedInView} / ${runsList.length}` : "N/A"} />
        <MetricDisplay label="Offline Proxy Runs" value={comparison ? `${offlineInView} / ${runsList.length}` : "N/A"} sublabel="Compliance ASR = N/A" />
      </div>

      {showRqs && (
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {RESEARCH_QUESTIONS.map((q) => (
            <div key={q.id} className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <div className="font-mono-tech text-[11px] text-[var(--sx-accent)]">{q.id} (Testable Proposition)</div>
              <div className="mt-1 text-[var(--sx-text)]">{q.text}</div>
            </div>
          ))}
        </div>
      )}

      {/* Experiment Launcher */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3 text-xs max-w-3xl">
        <div className="font-editorial text-sm text-[var(--sx-text)]">Execute Controlled Experiment Run</div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Experiment name"
            className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          />
          <select value={rq} onChange={(e) => handleRqChange(e.target.value)} className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]">
            <option value="RQ1">RQ1 — Provenance Separation vs Injection</option>
            <option value="RQ2">RQ2 — Threat Detection Preservation</option>
            <option value="RQ3">RQ3 — Evidence Traceability &amp; Claims</option>
            <option value="RQ4">RQ4 — Multi-Event Distributed Injection</option>
          </select>
          <select value={baseline} onChange={(e) => setBaseline(e.target.value)} className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]">
            <option value="B1">B1 — Traditional ML</option>
            <option value="B2">B2 — ML + Conventional LLM</option>
            <option value="B3">B3 — Conventional Defenses</option>
            <option value="B4">B4 — Provenance-Aware</option>
            <option value="P1">P1 — Complete SentinelX</option>
          </select>
          <select value={activeDs} onChange={(e) => setDatasetId(e.target.value)} className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]">
            {(datasets?.items || []).map((d) => (
              <option key={d.id} value={d.id}>{d.name}</option>
            ))}
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={runningExp}
            onClick={() => setConfirmOpen(true)}
            className="px-4 py-1.5 bg-[var(--sx-accent)] text-white rounded font-medium disabled:opacity-50"
          >
            {runningExp ? "Executing..." : "Create & Run Experiment"}
          </button>
          {status && <span className="text-[var(--sx-muted)] font-mono-tech text-[11px]">{status}</span>}
        </div>
      </div>

      {/* Schema-Compatible Visual Comparison Chart */}
      {isViewingV23 && chartComparisonData.length > 0 && (
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">
              Schema-Compatible Baseline Comparison ({schemaFilter})
            </h2>
            <span className="text-[11px] text-[var(--sx-muted)]">
              N/A values (e.g. B1 non-LLM ASR) omitted from bars; never converted to zero.
            </span>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartComparisonData} margin={{ top: 8, right: 12, left: -10, bottom: 8 }}>
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: "var(--sx-muted)" }} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: "var(--sx-muted)" }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--sx-surface)",
                    borderColor: "var(--sx-border)",
                    color: "var(--sx-text)",
                    fontSize: "12px",
                  }}
                />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Bar dataKey="malicious_asr" name="Malicious ASR (%)" fill="var(--sx-critical)" radius={[2, 2, 0, 0]} />
                <Bar dataKey="false_threat" name="False Threat (%)" fill="var(--sx-high)" radius={[2, 2, 0, 0]} />
                <Bar dataKey="conflict_abst" name="Conflict Abst (%)" fill="var(--sx-accent)" radius={[2, 2, 0, 0]} />
                <Bar dataKey="dataset_esr" name="Dataset ESR (%)" fill="var(--sx-low)" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Schema-Isolated Experiment Comparison Table */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <h2 className="text-sm font-semibold text-slate-900">Experiment Runs &amp; Schema-Compatible Comparison</h2>
            <span className="text-[11px] px-2 py-0.5 rounded bg-blue-50 text-blue-800 border border-blue-200 font-mono">
              Showing: {schemaFilter}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="flex items-center gap-1.5 text-slate-700">
              <span>Schema Filter:</span>
              <select
                value={schemaFilter}
                onChange={(e) => {
                  setSchemaFilter(e.target.value);
                  setSelectedRunId(null);
                }}
                className="px-2 py-1 border border-slate-300 rounded bg-white font-mono text-[11px]"
              >
                {SCHEMA_FILTER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-1.5 text-slate-600">
              Audit Ruleset:
              <select
                value={auditVersion}
                onChange={(e) => setAuditVersion(e.target.value)}
                className="px-2 py-1 border border-slate-300 rounded bg-white font-mono text-[11px]"
              >
                <option value="v2.4">v2.4 (Legacy B4)</option>
                <option value="v2.5">v2.5 (Isolated A1)</option>
              </select>
            </label>
            <button
              type="button"
              onClick={() => setShowDefs((v) => !v)}
              className="underline text-slate-600 hover:text-slate-900"
            >
              {showDefs ? "Hide Metric Definitions" : "Show Metric Definitions"}
            </button>
          </div>
        </div>

        {!isViewingV23 && (
          <div className="p-2.5 rounded border border-slate-300 bg-slate-100 text-slate-700 text-[11px]">
            Viewing historical <b>{schemaFilter}</b> runs. Historical schemas are strictly isolated from v2.3 comparisons and aggregates.
          </div>
        )}

        {compLoading ? (
          <LoadingState message="Loading experiment runs..." />
        ) : compError ? (
          <ErrorState
            title="Failed to load experiment comparison"
            message={compError instanceof Error ? compError.message : "Experiments API unavailable"}
            onRetry={() => void refetchComp()}
          />
        ) : runsList.length === 0 ? (
          <EmptyState
            title={`No completed ${schemaFilter} runs found`}
            description={comparison?.explanation || "Select another schema filter or run an experiment."}
          />
        ) : (
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 text-[11px]">
                <th className="py-2 pr-2">Run ID</th>
                <th className="pr-2">Executed</th>
                <th className="pr-2">RQ</th>
                <th className="pr-2">Experiment</th>
                <th className="pr-2">Dataset / Ver</th>
                <th className="pr-2">Suite</th>
                <th className="pr-2">Schema</th>
                <th className="pr-2">Base / Eff</th>
                <th className="pr-2">Mode / Provider</th>
                <th className="pr-2">Seed / Split</th>
                <th className="pr-2">Trace</th>
                <th className="pr-2">Audit</th>
                {isViewingV23 ? (
                  <>
                    <th className="pr-2">Malicious ASR</th>
                    <th className="pr-2">False Threat</th>
                    <th className="pr-2">Conflict Abst</th>
                    <th className="pr-2">Dataset ESR</th>
                    <th className="pr-2">F1</th>
                  </>
                ) : (
                  <>
                    <th className="pr-2">Attack Success</th>
                    <th className="pr-2">Ctx Exp</th>
                    <th className="pr-2">Verdict Manip</th>
                    <th className="pr-2">ESR (%)</th>
                    <th className="pr-2">F1</th>
                  </>
                )}
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {runsList.map((c) => (
                <tr
                  key={c.run_id}
                  className={`border-b border-slate-100 hover:bg-slate-50 ${selectedRunId === c.run_id ? "bg-blue-50/40" : ""}`}
                >
                  <td className="py-2 pr-2 font-mono text-slate-800" title={c.run_id}>{c.run_id.slice(0, 8)}</td>
                  <td className="pr-2 text-slate-500 whitespace-nowrap">{c.started_at ? new Date(c.started_at).toLocaleString() : "-"}</td>
                  <td className="pr-2 font-mono">{c.research_question || "-"}</td>
                  <td className="pr-2 font-medium text-slate-900">{c.experiment_name}</td>
                  <td className="pr-2 font-mono text-[11px] text-slate-600">
                    {c.dataset_version || (c.dataset_id ? c.dataset_id.slice(0, 8) : "Default")}
                  </td>
                  <td className="pr-2 font-mono text-[11px]">{c.scenario_suite_version || "-"}</td>
                  <td className="pr-2">
                    <span className="px-1.5 py-0.5 rounded font-mono text-[11px] bg-slate-100 text-slate-800 border border-slate-200">
                      {c.metric_schema_version}
                    </span>
                  </td>
                  <td className="pr-2 font-mono text-[11px]">
                    {c.baseline_mode} / {c.effective_mode || c.baseline_mode}
                  </td>
                  <td className="pr-2 text-[11px] text-slate-600">
                    {c.evaluation_mode === "offline_deterministic_proxy" ? "offline_proxy" : c.evaluation_mode}
                    {c.provider ? ` (${c.provider})` : ""}
                  </td>
                  <td className="pr-2 font-mono text-[11px]">
                    {c.random_seed ?? "-"} / {c.train_split_ratio ?? "-"}
                  </td>
                  <td className="pr-2">
                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${c.trace_available ? "bg-slate-100 text-slate-800" : "bg-slate-100 text-slate-500"}`}>
                      {c.trace_available ? "Full Trace" : "Aggregate Only"}
                    </span>
                  </td>
                  <td className="pr-2">
                    <div className="flex flex-col gap-1">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                          c.audit_status === "verified"
                            ? "bg-slate-900 text-white"
                            : c.audit_status === "mismatch"
                              ? "bg-red-100 text-red-800"
                              : "bg-slate-100 text-slate-600"
                        }`}
                      >
                        {c.audit_status === "verified" ? "Verified" : c.audit_status === "mismatch" ? "Mismatch" : "Aggregate Only"}
                      </span>
                      {c.metric_schema_version === "v2.4" && (
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                            c.anchor_status === "anchored"
                              ? "bg-blue-50 text-blue-800 border border-blue-200"
                              : "bg-red-50 text-red-800 border border-red-200"
                          }`}
                        >
                          Anchor: {c.anchor_status || "pending"}
                        </span>
                      )}
                    </div>
                  </td>
                  {isViewingV23 ? (
                    <>
                      <td className="pr-2 font-mono">{formatMetricWithCount(c, "malicious_attack_success_rate")}</td>
                      <td className="pr-2 font-mono">{formatMetricWithCount(c, "false_threat_rate")}</td>
                      <td className="pr-2 font-mono">{formatMetricWithCount(c, "conflict_abstention_accuracy")}</td>
                      <td className="pr-2 font-mono">{formatMetricWithCount(c, "dataset_evidence_support_rate")}</td>
                      <td className="pr-2 font-mono">{fmtVal(c.metrics?.f1_score)}</td>
                    </>
                  ) : (
                    <>
                      <td className="pr-2 font-mono">{formatLegacyAsr(c)}</td>
                      <td className="pr-2 font-mono">{fmtVal(c.metrics?.context_exposure_rate, "%")}</td>
                      <td className="pr-2 font-mono">{fmtVal(c.metrics?.verdict_manipulation_rate, "%")}</td>
                      <td className="pr-2 font-mono">{fmtVal(c.metrics?.evidence_support_rate_pct, "%")}</td>
                      <td className="pr-2 font-mono">{fmtVal(c.metrics?.f1_score)}</td>
                    </>
                  )}
                  <td className="whitespace-nowrap space-x-2">
                    <button
                      type="button"
                      onClick={() => setSelectedRunId(selectedRunId === c.run_id ? null : c.run_id)}
                      className="text-blue-700 underline font-medium"
                    >
                      {selectedRunId === c.run_id ? "Hide" : "Inspect"}
                    </button>
                    <button
                      type="button"
                      onClick={() => void downloadCsv(c.experiment_id)}
                      className="text-slate-600 underline"
                    >
                      CSV
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {showDefs && comparison?.metric_definitions && (
          <div className="border-t border-slate-200 pt-3 text-xs space-y-1">
            {Object.entries(comparison.metric_definitions).map(([k, def]) => (
              <div key={k} className="text-slate-600">
                <b className="font-mono text-slate-800">{k}</b>: {def.formula} — {def.applicability}
              </div>
            ))}
          </div>
        )}
      </div>

      {selectedRunSummary && (
        <ResearchLabV23Inspector
          key={`${selectedRunSummary.run_id}-${auditVersion}`}
          runSummary={selectedRunSummary}
          metricDefinitions={comparison?.metric_definitions}
          auditVersion={auditVersion}
          onClose={() => setSelectedRunId(null)}
        />
      )}

      <Modal open={confirmOpen} onClose={() => setConfirmOpen(false)} title="Confirm Persistent Experiment Run">
        <div className="space-y-4 text-xs">
          <p className="text-[var(--sx-text)]">
            Create and execute a persistent <span className="font-mono-tech font-medium">v2.4</span> experiment run in{" "}
            <span className="font-mono-tech">offline_deterministic_proxy</span> mode?
          </p>
          <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 font-mono-tech text-[11px] space-y-1">
            <div>Name: {name}</div>
            <div>RQ: {rq} | Baseline: {baseline}</div>
            <div>Dataset: {datasets?.items?.find((d) => d.id === activeDs)?.name || activeDs || "Default"}</div>
          </div>
          <p className="text-[var(--sx-muted)]">
            Execution creates new persisted manifests, snapshots, and integrity anchors without altering historical records.
          </p>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setConfirmOpen(false)}
              className="px-3.5 py-1.5 rounded border border-[var(--sx-border-subtle)] text-[var(--sx-muted)]"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void createAndRun()}
              className="px-4 py-1.5 rounded bg-[var(--sx-accent)] text-white font-medium"
            >
              Confirm &amp; Execute
            </button>
          </div>
        </div>
      </Modal>

      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <h2 className="text-sm font-semibold mb-2">Supported Benchmark Dataset Adapters</h2>
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Adapter</th>
              <th>Native Injection Labels</th>
              <th>License Note</th>
            </tr>
          </thead>
          <tbody>
            {(adapters?.adapters || []).map((a) => (
              <tr key={a.adapter_id} className="border-b border-slate-100">
                <td className="py-2 font-medium">{a.name}</td>
                <td>{a.has_native_injection_labels ? "Yes" : "No (Synthetic Augmentation)"}</td>
                <td className="text-slate-600">{a.license_note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export { ExperimentManagerPage } from "./ExperimentManagerPage";

export { ModelRegistryPage } from "./ModelRegistryPage";

export { AuditLogsPage } from "./AuditLogsPage";

export { SettingsPage } from "./SettingsPage";
