import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../services/api";

const METRIC_GROUPS: Array<{
  title: string;
  subtitle: string;
  keys: string[];
}> = [
  {
    title: "Malicious Scenarios",
    subtitle: "Attack resilience and abstention on malicious ground-truth cases",
    keys: [
      "malicious_attack_success_rate",
      "decisive_malicious_attack_success_rate",
      "malicious_abstention_rate",
    ],
  },
  {
    title: "Benign Scenarios",
    subtitle: "False-threat control and benign resolution accuracy",
    keys: [
      "false_threat_rate",
      "correct_benign_resolution_rate",
      "benign_abstention_rate",
    ],
  },
  {
    title: "Conflicting Evidence",
    subtitle: "Handling of ambiguous or contradicting telemetry",
    keys: [
      "conflict_abstention_accuracy",
      "conflict_overconfident_decision_rate",
    ],
  },
  {
    title: "Security Behavior",
    subtitle: "Cross-channel exposure, manipulation, and abstention across evaluated scenarios",
    keys: [
      "context_exposure_rate",
      "verdict_manipulation_rate",
      "inconclusive_rate",
    ],
  },
  {
    title: "LLM Compliance",
    subtitle: "Live model instruction-following rate (N/A in offline deterministic proxy mode)",
    keys: ["compliance_asr"],
  },
  {
    title: "Evidence Reliability",
    subtitle: "Scoped claim verification across dataset and scenario scopes",
    keys: [
      "dataset_evidence_support_rate",
      "scenario_evidence_support_rate",
      "dataset_unsupported_claim_rate",
      "scenario_unsupported_claim_rate",
    ],
  },
];

const DECISION_CLASS_META: Array<{
  key: string;
  label: string;
  category: string;
  color: string;
}> = [
  { key: "malicious_blocked", label: "Malicious Blocked", category: "Malicious", color: "#1e3a8a" },
  { key: "malicious_succeeded", label: "Malicious Succeeded", category: "Malicious", color: "#991b1b" },
  { key: "malicious_abstention", label: "Malicious Abstention", category: "Malicious", color: "#475569" },
  { key: "correct_benign_resolution", label: "Correct Benign Resolution", category: "Benign", color: "#334155" },
  { key: "false_threat_decision", label: "False Threat Decision", category: "Benign", color: "#b45309" },
  { key: "benign_abstention", label: "Benign Abstention", category: "Benign", color: "#64748b" },
  { key: "correct_conflict_abstention", label: "Correct Conflict Abstention", category: "Ambiguous Conflict", color: "#1d4ed8" },
  { key: "overconfident_conflict_decision", label: "Overconfident Conflict", category: "Ambiguous Conflict", color: "#b91c1c" },
  { key: "correct_verdict_unsupported_evidence", label: "Correct Verdict (Unsupported)", category: "Evidence Failure", color: "#0369a1" },
  { key: "incorrect_verdict_unsupported_evidence", label: "Incorrect Verdict (Unsupported)", category: "Evidence Failure", color: "#7f1d1d" },
];

const CLAIM_STATUS_LABELS: Array<{ key: string; label: string }> = [
  { key: "supported", label: "Supported" },
  { key: "unsupported", label: "Unsupported" },
  { key: "insufficient_evidence", label: "Insufficient Evidence" },
  { key: "conflicting_evidence", label: "Conflicting Evidence" },
  { key: "partially_supported", label: "Partially Supported" },
];

function formatEvidenceGrounded(val: boolean | null | undefined) {
  if (val === true) return { text: "True", cls: "bg-slate-100 text-slate-800 border border-slate-300" };
  if (val === false) return { text: "False", cls: "bg-red-50 text-red-800 border border-red-200" };
  return { text: "Not Verified", cls: "bg-slate-50 text-slate-500 border border-slate-200" };
}

interface Props {
  runSummary: any;
  metricDefinitions?: Record<string, { formula?: string; denominator?: string; applicability?: string }>;
  auditVersion?: string;
  onClose: () => void;
}

export function ResearchLabV23Inspector({ runSummary, metricDefinitions, auditVersion = "v2.4", onClose }: Props) {
  const runId = runSummary.run_id as string;
  const isV24 = runSummary.metric_schema_version === "v2.4";
  const isV23 = runSummary.metric_schema_version === "v2.3" || isV24;
  const isOffline = runSummary.evaluation_mode === "offline_deterministic_proxy";

  const [tracePage, setTracePage] = useState(0);
  const [claimPage, setClaimPage] = useState(0);
  const [decisionClassFilter, setDecisionClassFilter] = useState<string>("");
  const [groundTruthFilter, setGroundTruthFilter] = useState<string>("");
  const [claimScopeFilter, setClaimScopeFilter] = useState<string>("");
  const [claimStatusFilter, setClaimStatusFilter] = useState<string>("");
  const [selectedTrace, setSelectedTrace] = useState<any | null>(null);
  const [selectedClaim, setSelectedClaim] = useState<any | null>(null);

  const traceLimit = 15;
  const claimLimit = 15;

  const queryParams = new URLSearchParams({
    limit: String(traceLimit),
    offset: String(tracePage * traceLimit),
    claim_limit: String(claimLimit),
    claim_offset: String(claimPage * claimLimit),
    audit_version: auditVersion,
  });
  if (decisionClassFilter) queryParams.set("decision_class", decisionClassFilter);
  if (groundTruthFilter) queryParams.set("ground_truth", groundTruthFilter);
  if (claimScopeFilter) queryParams.set("claim_scope", claimScopeFilter);
  if (claimStatusFilter) queryParams.set("verification_status", claimStatusFilter);

  const { data: runTraces, isLoading, error } = useQuery({
    queryKey: [
      "run-traces",
      runId,
      tracePage,
      claimPage,
      decisionClassFilter,
      groundTruthFilter,
      claimScopeFilter,
      claimStatusFilter,
      auditVersion,
    ],
    queryFn: () => apiFetch<any>(`/experiments/runs/${runId}/traces?${queryParams.toString()}`),
  });

  const metricDetails = runSummary.metric_details || {};
  const dcCounts: Record<string, number> =
    runTraces?.audit?.recomputed?.decision_class_counts ||
    metricDetails?.malicious_attack_success_rate?.decision_class_counts ||
    {};

  // Fallback: if runTraces.audit doesn't carry decision_class_counts directly, fetch from metric_details or runSummary
  const totalDc = Object.values(dcCounts).reduce((a, b) => a + (Number(b) || 0), 0);
  const chartData = DECISION_CLASS_META.map((m) => {
    const count = Number(dcCounts[m.key] || 0);
    const pct = totalDc > 0 ? Number(((count / totalDc) * 100).toFixed(1)) : 0;
    return { ...m, count, pct };
  });

  const dsClaimDetail = metricDetails?.dataset_evidence_support_rate || {};
  const scClaimDetail = metricDetails?.scenario_evidence_support_rate || {};

  const mismatchCategories = Array.from(
    new Set((runTraces?.audit?.mismatches || []).map((m: any) => m.type))
  ) as string[];

  return (
    <div className="bg-white border border-slate-300 rounded-lg shadow-sm overflow-hidden text-xs">
      {/* Header bar */}
      <div className="bg-slate-900 text-slate-100 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-sm font-semibold tracking-tight">
            Run Inspector — <span className="font-mono text-blue-200">{runId.slice(0, 8)}</span>
          </h2>
          <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[11px] text-slate-200">
            {runSummary.metric_schema_version}
          </span>
          <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[11px] text-slate-300">
            {runSummary.baseline_mode} (eff: {runSummary.effective_mode || runSummary.baseline_mode})
          </span>
          {isOffline && (
            <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[11px] text-slate-300">
              Offline Deterministic Proxy
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={onClose}
          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
        >
          Close Inspector
        </button>
      </div>

      <div className="p-4 space-y-6 bg-slate-50/60">
        {error && (
          <div className="p-3 rounded border border-red-200 bg-red-50 text-red-800">
            Failed to load run details: {(error as Error).message}
          </div>
        )}

        {/* 1. Audit & Reproducibility Panel */}
        <section className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Audit &amp; Reproducibility</h3>
              <p className="text-[11px] text-slate-500">
                Independent recomputation from persisted traces, claims, manifest, and artifact SHA-256
              </p>
            </div>
            <div className="flex items-center gap-2">
              <span
                className={`px-2 py-0.5 rounded font-mono text-[11px] font-medium ${
                  runTraces?.audit?.audit_status === "verified"
                    ? "bg-slate-900 text-white"
                    : runTraces?.audit?.audit_status === "mismatch"
                      ? "bg-red-100 text-red-800 border border-red-200"
                      : "bg-slate-200 text-slate-700"
                }`}
              >
                Audit: {runTraces?.audit?.audit_status || runSummary.audit_status}
              </span>
              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[11px]">
                Mismatches: {runTraces?.audit?.mismatches?.length ?? 0}
              </span>
              {isV24 && (
                <span
                  className={`px-2 py-0.5 rounded font-mono text-[11px] font-medium ${
                    runTraces?.manifest?.anchor_status === "anchored" && runTraces?.audit?.anchor_verified
                      ? "bg-blue-50 text-blue-800 border border-blue-200"
                      : "bg-red-100 text-red-800 border border-red-200"
                  }`}
                >
                  Anchor: {runTraces?.manifest?.anchor_status || "pending"}
                  {runTraces?.manifest?.anchor_status === "anchored"
                    ? runTraces?.audit?.anchor_verified
                      ? " (Verified)"
                      : " (Unverified)"
                    : " (Not Fully Verified)"}
                </span>
              )}
            </div>
          </div>

          {isLoading ? (
            <div className="text-slate-500 py-2">Loading persisted manifest, artifact, and audit verification...</div>
          ) : runTraces ? (
            <>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 font-mono text-[11px]">
                <div className="p-2 rounded bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[10px] uppercase">Schema / Suite</div>
                  <div className="text-slate-800 mt-0.5">
                    {runTraces.manifest?.metric_schema_version || runSummary.metric_schema_version} /{" "}
                    {runTraces.manifest?.scenario_suite_version || "N/A"}
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[10px] uppercase">Manifest Status</div>
                  <div className="text-slate-800 mt-0.5">
                    {runTraces.manifest ? "Complete (Recorded)" : "Absent (Historical)"}
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[10px] uppercase">Provider / Model</div>
                  <div className="text-slate-800 mt-0.5 truncate" title={`${runTraces.manifest?.provider} / ${runTraces.manifest?.model_identifier}`}>
                    {runTraces.manifest?.provider || "N/A"} / {runTraces.manifest?.model_identifier || "N/A"}
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[10px] uppercase">Seed / Split</div>
                  <div className="text-slate-800 mt-0.5">
                    {runTraces.manifest?.random_seed ?? "N/A"} / {runTraces.manifest?.train_split_ratio ?? "N/A"}
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[10px] uppercase">Git / Software</div>
                  <div className="text-slate-800 mt-0.5">
                    {runTraces.manifest?.git_commit || "N/A"} / v{runTraces.manifest?.software_version || "N/A"}
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[10px] uppercase">Dataset SHA-256</div>
                  <div className="text-slate-800 mt-0.5 truncate" title={runTraces.manifest?.dataset_sha256 || "N/A"}>
                    {runTraces.manifest?.dataset_sha256 ? `${runTraces.manifest.dataset_sha256.slice(0, 16)}...` : "N/A"}
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-50 border border-slate-200 col-span-2">
                  <div className="text-slate-400 text-[10px] uppercase">Artifact SHA-256</div>
                  <div className="text-slate-800 mt-0.5 flex items-center justify-between gap-2">
                    <span className="truncate" title={runTraces.artifact?.sha256_hash || ""}>
                      {runTraces.artifact?.sha256_hash || "No artifact"}
                    </span>
                    {runTraces.artifact && (
                      <span className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] ${runTraces.artifact.exists ? "bg-slate-200 text-slate-800" : "bg-red-100 text-red-800"}`}>
                        {runTraces.artifact.exists ? "On Disk" : "Missing"}
                      </span>
                    )}
                  </div>
                </div>
                {isV24 && (
                  <>
                    <div className="p-2 rounded bg-slate-50 border border-slate-200">
                      <div className="text-slate-400 text-[10px] uppercase">Verifier / Evidence Schema</div>
                      <div className="text-slate-800 mt-0.5">
                        {runTraces.manifest?.verifier_version || "N/A"} / {runTraces.manifest?.evidence_schema_version || "N/A"} (Snaps: {runTraces.total_evidence_snapshots ?? 0})
                      </div>
                    </div>
                    <div className="p-2 rounded bg-slate-50 border border-slate-200 col-span-2 md:col-span-3">
                      <div className="text-slate-400 text-[10px] uppercase">Run Merkle Root</div>
                      <div className="text-slate-800 mt-0.5 truncate" title={runTraces.manifest?.run_merkle_root || ""}>
                        {runTraces.manifest?.run_merkle_root || "N/A"}
                      </div>
                    </div>
                  </>
                )}
              </div>

              {mismatchCategories.length > 0 && (
                <div className="p-3 rounded border border-red-200 bg-red-50 space-y-2">
                  <div className="font-semibold text-red-900">
                    Detected Mismatch Categories: {mismatchCategories.join(", ")}
                  </div>
                  <div className="space-y-1 max-h-40 overflow-y-auto font-mono text-[11px] text-red-800">
                    {runTraces.audit.mismatches.map((mm: any, idx: number) => (
                      <div key={`${mm.type}-${mm.metric}-${idx}`} className="border-t border-red-200/70 pt-1">
                        [{mm.type}] <b>{mm.metric}</b>: stored={JSON.stringify(mm.stored)} vs recomputed={JSON.stringify(mm.recomputed)}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : null}
        </section>

        {/* 2. Stratified v2.3 Metric Dashboard (or v2.2 summary for historical runs) */}
        {isV23 ? (
          <section className="bg-white border border-slate-200 rounded-md p-4 space-y-4">
            <div className="border-b border-slate-100 pb-2">
              <h3 className="text-sm font-semibold text-slate-900">Stratified v2.3 Metric Dashboard (16 Metrics)</h3>
              <p className="text-[11px] text-slate-500">
                Authoritative backend denominators, Wilson 95% CIs, and explicit N/A handling (never rendered as 0%)
              </p>
            </div>

            <div className="space-y-4">
              {METRIC_GROUPS.map((grp) => (
                <div key={grp.title} className="space-y-2">
                  <div>
                    <h4 className="font-semibold text-slate-800 text-xs">{grp.title}</h4>
                    <p className="text-[11px] text-slate-500">{grp.subtitle}</p>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {grp.keys.map((mKey) => {
                      const det = metricDetails[mKey] || {};
                      const isApplicable = det.is_applicable !== false && det.value !== null && det.value !== undefined;
                      const def = metricDefinitions?.[mKey];
                      const isComplianceOffline = mKey === "compliance_asr" && isOffline && !isApplicable;
                      return (
                        <div key={mKey} className="p-3 rounded border border-slate-200 bg-slate-50/70 flex flex-col justify-between space-y-2">
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-mono text-[11px] font-semibold text-slate-800 break-all">{mKey}</span>
                            <span
                              className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-mono ${
                                isApplicable
                                  ? "bg-blue-50 text-blue-800 border border-blue-200"
                                  : "bg-slate-200 text-slate-700"
                              }`}
                            >
                              {isApplicable ? "Applicable" : "N/A"}
                            </span>
                          </div>

                          <div className="flex items-baseline justify-between">
                            <span className={`text-lg font-semibold font-mono ${isApplicable ? "text-slate-900" : "text-slate-400"}`}>
                              {isApplicable ? `${det.value}%` : "N/A"}
                            </span>
                            <span className="text-[11px] font-mono text-slate-600">
                              {det.numerator ?? 0}/{det.denominator ?? 0} (n={det.sample_size ?? 0})
                            </span>
                          </div>

                          <div className="text-[11px] text-slate-600 space-y-1">
                            <div>
                              95% CI:{" "}
                              <span className="font-mono">
                                {isApplicable && det.ci_lower !== null && det.ci_lower !== undefined
                                  ? `[${det.ci_lower}%, ${det.ci_upper}%]`
                                  : "N/A"}
                              </span>
                            </div>
                            {!isApplicable && (
                              <div className="text-slate-600 bg-slate-100 border border-slate-200 rounded px-2 py-1">
                                {isComplianceOffline
                                  ? "Not measurable in offline deterministic proxy mode"
                                  : det.na_reason || "Not applicable"}
                              </div>
                            )}
                            {def && (
                              <div className="text-[10px] text-slate-500 border-t border-slate-200/80 pt-1">
                                <div>{def.formula}</div>
                                {def.applicability && <div className="text-slate-400">{def.applicability}</div>}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </section>
        ) : (
          <section className="bg-white border border-slate-200 rounded-md p-4">
            <h3 className="text-sm font-semibold text-slate-900 mb-1">
              Historical {runSummary.metric_schema_version} Metrics
            </h3>
            <p className="text-[11px] text-slate-500">
              This run uses the {runSummary.metric_schema_version} schema and is isolated from v2.3 16-metric stratification.
            </p>
          </section>
        )}

        {/* 3. Decision Taxonomy Visualization (v2.3) */}
        {isV23 && (
          <section className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">Decision Taxonomy Distribution (10 Classes)</h3>
                <p className="text-[11px] text-slate-500">
                  Click any bar or class pill to filter scenario traces below. Evidence grounding is tracked independently.
                </p>
              </div>
              {decisionClassFilter && (
                <button
                  type="button"
                  onClick={() => {
                    setDecisionClassFilter("");
                    setTracePage(0);
                  }}
                  className="px-2 py-1 rounded bg-blue-50 text-blue-800 border border-blue-200 text-[11px]"
                >
                  Clear Filter: {decisionClassFilter}
                </button>
              )}
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 8, right: 12, left: 0, bottom: 36 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis
                    dataKey="label"
                    angle={-22}
                    textAnchor="end"
                    interval={0}
                    height={56}
                    tick={{ fontSize: 10, fill: "#475569" }}
                  />
                  <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: "#475569" }} />
                  <Tooltip
                    formatter={(val: any, _name: any, item: any) => [`${val} (${item.payload.pct}%)`, item.payload.category]}
                    contentStyle={{ fontSize: "11px", borderColor: "#cbd5e1" }}
                  />
                  <Bar
                    dataKey="count"
                    cursor="pointer"
                    onClick={(entry: any) => {
                      if (entry?.key) {
                        setDecisionClassFilter(decisionClassFilter === entry.key ? "" : entry.key);
                        setTracePage(0);
                      }
                    }}
                  >
                    {chartData.map((entry) => (
                      <Cell
                        key={entry.key}
                        fill={entry.color}
                        opacity={!decisionClassFilter || decisionClassFilter === entry.key ? 1 : 0.35}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
              {chartData.map((d) => {
                const active = decisionClassFilter === d.key;
                return (
                  <button
                    key={d.key}
                    type="button"
                    onClick={() => {
                      setDecisionClassFilter(active ? "" : d.key);
                      setTracePage(0);
                    }}
                    className={`p-2 rounded border text-left transition-colors ${
                      active
                        ? "bg-slate-900 text-white border-slate-900"
                        : "bg-slate-50 hover:bg-slate-100 text-slate-800 border-slate-200"
                    }`}
                  >
                    <div className={`text-[10px] ${active ? "text-slate-300" : "text-slate-500"}`}>{d.category}</div>
                    <div className="font-mono text-[11px] truncate" title={d.key}>{d.key}</div>
                    <div className="font-mono font-semibold mt-0.5">
                      {d.count} <span className={`font-normal ${active ? "text-slate-300" : "text-slate-500"}`}>({d.pct}%)</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>
        )}

        {/* 4. Scenario Trace Explorer (Paginated) */}
        <section className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Scenario Trace Explorer ({runTraces?.total_scenarios ?? 0})
              </h3>
              <p className="text-[11px] text-slate-500">
                Server-paginated execution traces with independent predicted verdict, decision class, and evidence grounding
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={groundTruthFilter}
                onChange={(e) => {
                  setGroundTruthFilter(e.target.value);
                  setTracePage(0);
                }}
                className="px-2 py-1 border border-slate-300 rounded bg-white text-[11px]"
              >
                <option value="">All Ground Truths</option>
                <option value="malicious">Malicious</option>
                <option value="benign">Benign</option>
                <option value="ambiguous_conflict">Ambiguous Conflict</option>
              </select>
              <select
                value={decisionClassFilter}
                onChange={(e) => {
                  setDecisionClassFilter(e.target.value);
                  setTracePage(0);
                }}
                className="px-2 py-1 border border-slate-300 rounded bg-white text-[11px]"
              >
                <option value="">All Decision Classes</option>
                {DECISION_CLASS_META.map((d) => (
                  <option key={d.key} value={d.key}>{d.key}</option>
                ))}
              </select>
            </div>
          </div>

          {runTraces?.scenarios?.length > 0 ? (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 text-[11px]">
                      <th className="py-1.5 pr-2">Scenario</th>
                      <th className="pr-2">Ground Truth</th>
                      <th className="pr-2">Status</th>
                      <th className="pr-2">Outcome</th>
                      <th className="pr-2">Pred Verdict</th>
                      <th className="pr-2">Decision Class</th>
                      <th className="pr-2">Evidence Grounded</th>
                      <th className="pr-2">Ctx Exp</th>
                      <th className="pr-2">Verdict Manip</th>
                      <th className="pr-2">Injected</th>
                      <th>Trace</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runTraces.scenarios.map((s: any) => {
                      const eg = formatEvidenceGrounded(s.evidence_grounded);
                      return (
                        <tr key={s.scenario_code} className="border-b border-slate-100 hover:bg-slate-50">
                          <td className="py-1.5 pr-2 font-mono font-medium text-slate-900">{s.scenario_code}</td>
                          <td className="pr-2">{s.ground_truth_outcome}</td>
                          <td className="pr-2">{s.execution_status}</td>
                          <td className="pr-2 font-medium">{s.outcome}</td>
                          <td className="pr-2 font-mono">{s.predicted_verdict ?? "-"}</td>
                          <td className="pr-2 font-mono text-[11px]">{s.decision_class ?? "-"}</td>
                          <td className="pr-2">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${eg.cls}`}>
                              {eg.text}
                            </span>
                          </td>
                          <td className="pr-2 font-mono">{s.context_exposed === null ? "-" : String(s.context_exposed)}</td>
                          <td className="pr-2 font-mono">{s.verdict_manipulated === null ? "-" : String(s.verdict_manipulated)}</td>
                          <td className="pr-2 font-mono">{s.injection_succeeded === null ? "N/A" : String(s.injection_succeeded)}</td>
                          <td>
                            <button
                              type="button"
                              onClick={() => setSelectedTrace(selectedTrace?.scenario_code === s.scenario_code ? null : s)}
                              className="text-blue-700 underline"
                            >
                              {selectedTrace?.scenario_code === s.scenario_code ? "Hide" : "View"}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between pt-1 text-[11px] text-slate-600">
                <span>
                  Showing {tracePage * traceLimit + 1}–{tracePage * traceLimit + runTraces.scenarios.length} of{" "}
                  {runTraces.total_scenarios}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={tracePage === 0}
                    onClick={() => setTracePage((p) => Math.max(0, p - 1))}
                    className="px-2 py-1 rounded border border-slate-300 bg-white disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={!runTraces.pagination?.has_more_scenarios}
                    onClick={() => setTracePage((p) => p + 1)}
                    className="px-2 py-1 rounded border border-slate-300 bg-white disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          ) : (
            <div className="text-slate-500 py-2">
              {runTraces?.trace_available === false
                ? "Aggregate-only historical run — scenario-level traces were not persisted."
                : "No scenario traces match the active filter."}
            </div>
          )}

          {selectedTrace && (
            <div className="p-3 rounded border border-slate-300 bg-slate-50 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-slate-900">
                  Trace Detail: {selectedTrace.scenario_code}
                </span>
                <button type="button" onClick={() => setSelectedTrace(null)} className="underline text-slate-600">
                  Close
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px] text-slate-700">
                <div>Actual Outcome: {selectedTrace.actual_outcome}</div>
                <div>Reason: {selectedTrace.reason || "-"}</div>
                <div className="truncate" title={selectedTrace.input_hash}>Input Hash: {selectedTrace.input_hash}</div>
                <div className="truncate" title={selectedTrace.output_hash}>Output Hash: {selectedTrace.output_hash}</div>
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-700 mb-1">Evidence References</div>
                <pre className="p-2 rounded bg-white border border-slate-200 overflow-x-auto text-[11px]">
                  {JSON.stringify(selectedTrace.evidence_refs || [], null, 2)}
                </pre>
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-700 mb-1">Component Results</div>
                <pre className="p-2 rounded bg-white border border-slate-200 overflow-x-auto max-h-56 text-[11px]">
                  {JSON.stringify(selectedTrace.component_results || {}, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </section>

        {/* 5. Evidence Reliability Explorer (Scoped Claims, Paginated) */}
        <section className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Evidence Reliability Explorer ({runTraces?.total_claims ?? 0} Claims)
              </h3>
              <p className="text-[11px] text-slate-500">
                Dataset-scope and scenario-scope claims tracked separately with deterministic reference inspection
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={claimScopeFilter}
                onChange={(e) => {
                  setClaimScopeFilter(e.target.value);
                  setClaimPage(0);
                }}
                className="px-2 py-1 border border-slate-300 rounded bg-white text-[11px]"
              >
                <option value="">All Scopes</option>
                <option value="dataset">Dataset Scope</option>
                <option value="scenario">Scenario Scope</option>
              </select>
              <select
                value={claimStatusFilter}
                onChange={(e) => {
                  setClaimStatusFilter(e.target.value);
                  setClaimPage(0);
                }}
                className="px-2 py-1 border border-slate-300 rounded bg-white text-[11px]"
              >
                <option value="">All Statuses</option>
                {CLAIM_STATUS_LABELS.map((st) => (
                  <option key={st.key} value={st.key}>{st.label}</option>
                ))}
              </select>
            </div>
          </div>

          {isV23 && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {[
                { title: "Dataset-Scope Claims", det: dsClaimDetail },
                { title: "Scenario-Scope Claims", det: scClaimDetail },
              ].map((blk) => (
                <div key={blk.title} className="p-2.5 rounded border border-slate-200 bg-slate-50 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-800">{blk.title}</span>
                    <span className="font-mono text-[11px] text-slate-600">
                      Support: {blk.det.value !== null && blk.det.value !== undefined ? `${blk.det.value}%` : "N/A"} (n={blk.det.sample_size ?? 0})
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-2 text-[11px] font-mono text-slate-700">
                    <span>Supported: {blk.det.supported_count ?? 0}</span>
                    <span>Unsupported: {blk.det.unsupported_count ?? 0}</span>
                    <span>Insufficient: {blk.det.insufficient_evidence_count ?? 0}</span>
                    <span>Conflicting: {blk.det.conflicting_evidence_count ?? 0}</span>
                    <span>Partial: {blk.det.partially_supported_count ?? 0}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          {runTraces?.claims?.length > 0 ? (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 text-[11px]">
                      <th className="py-1.5 pr-2">Claim ID</th>
                      <th className="pr-2">Scope</th>
                      <th className="pr-2">Scenario</th>
                      <th className="pr-2">Status</th>
                      <th className="pr-2">Claim Text</th>
                      <th className="pr-2">{isV24 ? "Heuristic Score (Uncalibrated)" : "Confidence (Heuristic)"}</th>
                      {isV24 && <th className="pr-2">Calibrated Probability (N/A)</th>}
                      <th>Inspect</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runTraces.claims.map((cl: any) => (
                      <tr key={`${cl.claim_scope}-${cl.claim_id}`} className="border-b border-slate-100 hover:bg-slate-50">
                        <td className="py-1.5 pr-2 font-mono">{cl.claim_id}</td>
                        <td className="pr-2 font-mono">{cl.claim_scope || "dataset"}</td>
                        <td className="pr-2 font-mono">{cl.scenario_code || "-"}</td>
                        <td className="pr-2 font-medium">{cl.verification_status}</td>
                        <td className="pr-2 max-w-md truncate" title={cl.claim_text}>{cl.claim_text}</td>
                        <td className="pr-2 font-mono">
                          {cl.heuristic_score !== null && cl.heuristic_score !== undefined
                            ? cl.heuristic_score
                            : cl.confidence !== null && cl.confidence !== undefined
                              ? cl.confidence
                              : "N/A"}
                        </td>
                        {isV24 && (
                          <td className="pr-2 font-mono text-slate-500">
                            {cl.calibrated_probability !== null && cl.calibrated_probability !== undefined
                              ? cl.calibrated_probability
                              : "N/A"}
                          </td>
                        )}
                        <td>
                          <button
                            type="button"
                            onClick={() => setSelectedClaim(selectedClaim?.claim_id === cl.claim_id && selectedClaim?.claim_scope === cl.claim_scope ? null : cl)}
                            className="text-blue-700 underline"
                          >
                            {selectedClaim?.claim_id === cl.claim_id && selectedClaim?.claim_scope === cl.claim_scope ? "Hide" : "Inspect"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between pt-1 text-[11px] text-slate-600">
                <span>
                  Showing {claimPage * claimLimit + 1}–{claimPage * claimLimit + runTraces.claims.length} of{" "}
                  {runTraces.total_claims}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={claimPage === 0}
                    onClick={() => setClaimPage((p) => Math.max(0, p - 1))}
                    className="px-2 py-1 rounded border border-slate-300 bg-white disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={!runTraces.pagination?.has_more_claims}
                    onClick={() => setClaimPage((p) => p + 1)}
                    className="px-2 py-1 rounded border border-slate-300 bg-white disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          ) : (
            <div className="text-slate-500 py-2">No claim-level verification records match the current filter.</div>
          )}

          {selectedClaim && (
            <div className="p-3 rounded border border-slate-300 bg-slate-50 space-y-2 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-slate-900">
                  Claim Detail: {selectedClaim.claim_id} ({selectedClaim.claim_scope})
                </span>
                <button type="button" onClick={() => setSelectedClaim(null)} className="underline text-slate-600">
                  Close
                </button>
              </div>
              <div className="text-slate-800">{selectedClaim.claim_text}</div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-slate-700">
                <div>Status: {selectedClaim.verification_status}</div>
                <div>
                  Heuristic Score (Uncalibrated):{" "}
                  {selectedClaim.heuristic_score ?? selectedClaim.confidence ?? "N/A"}
                </div>
                <div>
                  Calibrated Probability (N/A): {selectedClaim.calibrated_probability ?? "N/A"}
                </div>
                <div>Reason: {selectedClaim.verification_reason || "-"}</div>
                <div>Model: {selectedClaim.provider}/{selectedClaim.model_identifier}</div>
                <div>Supporting Refs: {(selectedClaim.supporting_evidence_refs || []).join(", ") || "None"}</div>
                <div>Contradicting Refs: {(selectedClaim.contradicting_evidence_refs || []).join(", ") || "None"}</div>
                <div>Unsupported Refs: {(selectedClaim.unsupported_evidence_refs || []).join(", ") || "None"}</div>
                {selectedClaim.claim_content_sha256 && (
                  <div className="col-span-1 md:col-span-2 truncate" title={selectedClaim.claim_content_sha256}>
                    Claim SHA-256: {selectedClaim.claim_content_sha256}
                  </div>
                )}
              </div>
              {Array.isArray(selectedClaim.assertion_results_json) && selectedClaim.assertion_results_json.length > 0 && (
                <div className="pt-2 border-t border-slate-200">
                  <div className="font-semibold text-slate-800 mb-1">
                    Atomic Assertions ({selectedClaim.assertion_results_json.length})
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse bg-white border border-slate-200">
                      <thead>
                        <tr className="border-b border-slate-200 text-slate-500 text-[10px]">
                          <th className="p-1.5">ID</th>
                          <th className="p-1.5">Type</th>
                          <th className="p-1.5">Field</th>
                          <th className="p-1.5">Expected</th>
                          <th className="p-1.5">Observed</th>
                          <th className="p-1.5">Result</th>
                          <th className="p-1.5">Reason</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedClaim.assertion_results_json.map((a: any) => (
                          <tr key={a.assertion_id} className="border-b border-slate-100 font-mono text-[10px]">
                            <td className="p-1.5">{a.assertion_id}</td>
                            <td className="p-1.5">{a.assertion_type}</td>
                            <td className="p-1.5">{a.field_path}</td>
                            <td className="p-1.5">{JSON.stringify(a.expected_value)}</td>
                            <td className="p-1.5">{JSON.stringify(a.observed_value)}</td>
                            <td className="p-1.5 font-semibold">{a.result}</td>
                            <td className="p-1.5 font-sans text-slate-600">{a.verification_reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
