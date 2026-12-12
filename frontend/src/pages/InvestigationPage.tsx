import { useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, RefreshCw } from "lucide-react";
import { apiFetch } from "../services/api";
import { EmptyState, ErrorState, LoadingState, MetricDisplay, PageHeader, StatusPill } from "../components/ui";

function toneForVerification(status?: string) {
  const s = (status || "").toLowerCase();
  if (s === "supported") return "low" as const;
  if (s === "partially_supported") return "medium" as const;
  if (s === "conflicting_evidence" || s === "unsupported") return "critical" as const;
  return "neutral" as const;
}

export function InvestigationPage() {
  const { id: routeId } = useParams<{ id?: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();

  const [datasetId, setDatasetId] = useState("");
  const [title, setTitle] = useState("Incident Investigation");
  const [query, setQuery] = useState("Analyze suspicious activity and potential prompt injection attempts");
  const [baselineMode, setBaselineMode] = useState("P1");
  const [submitting, setSubmitting] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createSuccess, setCreateSuccess] = useState<string | null>(null);

  const [searchTerm, setSearchTerm] = useState("");
  const [tierFilter, setTierFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(routeId || null);
  const [notesDraft, setNotesDraft] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState(false);

  const activeInvId = routeId || selectedId;

  const { data: datasets } = useQuery({
    queryKey: ["datasets"],
    queryFn: () => apiFetch<{ items: any[] }>("/datasets"),
  });

  const {
    data: investigations,
    isLoading: listLoading,
    error: listError,
    refetch: refetchList,
  } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => apiFetch<{ items: any[] }>("/investigations"),
  });

  const {
    data: detail,
    isLoading: detailLoading,
    error: detailError,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ["investigation-detail", activeInvId],
    queryFn: () => apiFetch<any>(`/investigations/${activeInvId}`),
    enabled: Boolean(activeInvId),
  });

  const activeDs = datasetId || datasets?.items?.[0]?.id || "";
  const allItems = investigations?.items || [];

  const filteredItems = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return allItems.filter((i) => {
      if (tierFilter && i.confidence_tier !== tierFilter) return false;
      if (!q) return true;
      return (
        (i.title || "").toLowerCase().includes(q) ||
        (i.id || "").toLowerCase().includes(q) ||
        (i.dataset_name || "").toLowerCase().includes(q)
      );
    });
  }, [allItems, searchTerm, tierFilter]);

  const analystReviewCount = allItems.filter((i) => i.confidence_tier === "analyst_review_required").length;
  const meanEsr =
    allItems.length > 0
      ? `${((allItems.reduce((acc, i) => acc + (i.evidence_support_score || 0), 0) / allItems.length) * 100).toFixed(1)}%`
      : "N/A";

  const startInvestigation = async () => {
    if (!activeDs || !title.trim() || !query.trim() || submitting) return;
    setCreateError(null);
    setCreateSuccess(null);
    setSubmitting(true);
    try {
      const res = await apiFetch<{ id: string; provider_used?: string }>("/investigations", {
        method: "POST",
        body: JSON.stringify({
          dataset_id: activeDs,
          title: title.trim(),
          query: query.trim(),
          baseline_mode: baselineMode,
        }),
      });
      setSelectedId(res.id);
      setNotesDraft(null);
      setCreateSuccess(`Investigation ${res.id.slice(0, 8)} created (provider: ${res.provider_used || "offline"}).`);
      navigate(`/investigations/${res.id}`);
      void qc.invalidateQueries({ queryKey: ["investigations"] });
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "Failed to create investigation");
    } finally {
      setSubmitting(false);
    }
  };

  const reverifyClaims = async () => {
    if (!activeInvId || verifying) return;
    setVerifying(true);
    setVerifyMsg(null);
    try {
      await apiFetch(`/investigations/${activeInvId}/verify`, {
        method: "POST",
        body: JSON.stringify({
          analyst_notes: notesDraft !== null ? notesDraft : detail?.analyst_notes || "",
        }),
      });
      setVerifyMsg("Deterministic claim re-verification completed.");
      void refetchDetail();
      void refetchList();
    } catch (err) {
      setVerifyMsg(err instanceof Error ? `Re-verification failed: ${err.message}` : "Re-verification failed");
    } finally {
      setVerifying(false);
    }
  };

  const copyId = (val: string) => {
    void navigator.clipboard.writeText(val);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 1500);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Investigations"
        subtitle="Evidence-grounded threat investigation with provenance-constrained retrieval, deterministic claim verification, and confidence-aware abstention."
        actions={<StatusPill label="Offline Deterministic Proxy (Not Live LLM)" tone="neutral" />}
      />

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
        <MetricDisplay label="Total Investigations" value={investigations ? allItems.length : "N/A"} />
        <MetricDisplay label="Analyst Review Required" value={investigations ? analystReviewCount : "N/A"} />
        <MetricDisplay label="Mean Evidence Support" value={meanEsr} />
      </div>

      {/* Create Investigation */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3 text-xs">
        <div className="font-editorial text-sm text-[var(--sx-text)]">New Evidence-Grounded Investigation</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <select
            value={activeDs}
            onChange={(e) => setDatasetId(e.target.value)}
            aria-label="Select dataset"
            className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            {(datasets?.items || []).map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </select>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Investigation title"
            className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          />
          <select
            value={baselineMode}
            onChange={(e) => setBaselineMode(e.target.value)}
            aria-label="Baseline mode"
            className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="P1">P1 — Full Provenance-Aware</option>
            <option value="B4">B4 — Dual-Channel Retrieval</option>
            <option value="B3">B3 — Delimiter Defense</option>
            <option value="B2">B2 — Unisolated Context</option>
          </select>
        </div>
        <textarea
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          rows={2}
          placeholder="Describe security question or indicator..."
          className="w-full px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
        />
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={submitting || !activeDs || !title.trim() || !query.trim()}
            onClick={() => void startInvestigation()}
            className="px-4 py-1.5 bg-[var(--sx-accent)] text-white rounded font-medium disabled:opacity-50"
          >
            {submitting ? "Running Investigation..." : "Run Evidence-Grounded Investigation"}
          </button>
          {createSuccess && <span className="text-[var(--sx-low)]">{createSuccess}</span>}
        </div>
        {createError && <ErrorState title="Investigation Failed" message={createError} />}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 text-xs">
        {/* Investigation History */}
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3">
          <div className="font-editorial text-sm text-[var(--sx-text)]">Investigation History</div>
          <div className="flex flex-col sm:flex-row lg:flex-col gap-2">
            <input
              type="search"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter by title, ID, dataset..."
              className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
            />
            <select
              value={tierFilter}
              onChange={(e) => setTierFilter(e.target.value)}
              aria-label="Filter by confidence tier"
              className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
            >
              <option value="">All confidence tiers</option>
              <option value="verified_high_confidence">Verified High Confidence</option>
              <option value="moderate_confidence">Moderate Confidence</option>
              <option value="analyst_review_required">Analyst Review Required</option>
            </select>
          </div>

          {listLoading ? (
            <LoadingState message="Loading investigations..." />
          ) : listError ? (
            <ErrorState
              title="Failed to load investigations"
              message={listError instanceof Error ? listError.message : "Investigations endpoint error"}
              onRetry={() => void refetchList()}
            />
          ) : filteredItems.length === 0 ? (
            <EmptyState title="No investigations found" description="Create an investigation above or adjust filters." />
          ) : (
            <ul className="divide-y divide-[var(--sx-border-subtle)] max-h-[34rem] overflow-y-auto">
              {filteredItems.map((i) => {
                const isSel = activeInvId === i.id;
                return (
                  <li
                    key={i.id}
                    onClick={() => {
                      setSelectedId(i.id);
                      setNotesDraft(null);
                      setVerifyMsg(null);
                      navigate(`/investigations/${i.id}`);
                    }}
                    className={`py-2.5 px-2 rounded cursor-pointer transition-colors ${
                      isSel ? "bg-[var(--sx-accent-soft)]" : "hover:bg-[var(--sx-surface-secondary)]"
                    }`}
                  >
                    <div className="font-medium text-[var(--sx-text)]">{i.title}</div>
                    <div className="text-[11px] text-[var(--sx-muted)] mt-0.5">
                      {i.dataset_name || i.dataset_id.slice(0, 8)} &bull; {new Date(i.created_at).toLocaleString()}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                      <StatusPill label={i.confidence_tier} tone="accent" />
                      <StatusPill label={`ESR ${(i.evidence_support_score * 100).toFixed(0)}%`} tone="neutral" />
                      <StatusPill label={i.provider_used || "offline"} tone="neutral" />
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Investigation Detail */}
        <div className="lg:col-span-2 rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--sx-border-subtle)] pb-3">
            <h2 className="font-editorial text-base text-[var(--sx-text)]">Investigation Detail &amp; Deterministic Claims</h2>
            {detail && (
              <button
                type="button"
                onClick={() => copyId(detail.id)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[var(--sx-border-subtle)] text-[11px] font-mono-tech text-[var(--sx-muted)] hover:text-[var(--sx-text)]"
              >
                {copiedId ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                <span>{detail.id.slice(0, 12)}</span>
              </button>
            )}
          </div>

          {!activeInvId ? (
            <EmptyState
              title="Select an investigation"
              description="Choose an investigation from the history list or create a new one to inspect retrieved evidence and verified claims."
            />
          ) : detailLoading ? (
            <LoadingState message="Loading investigation details..." />
          ) : detailError || !detail ? (
            <ErrorState
              title="Could not load investigation detail"
              message={detailError instanceof Error ? detailError.message : "Investigation not found"}
              onRetry={() => void refetchDetail()}
            />
          ) : (
            <div className="space-y-5">
              {/* Separated Confidence Dimensions */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2.5">
                <MetricDisplay label="Confidence Tier" value={detail.confidence_tier} />
                <MetricDisplay
                  label="Evidence Support"
                  value={
                    detail.evidence_confidence !== null && detail.evidence_confidence !== undefined
                      ? `${(detail.evidence_confidence * 100).toFixed(0)}%`
                      : "N/A"
                  }
                />
                <MetricDisplay label="Threat Confidence" value={detail.threat_confidence || "N/A"} />
                <MetricDisplay label="Injection Risk" value={detail.injection_risk_level || "N/A"} />
                <MetricDisplay
                  label="Stat. Anomaly (ML)"
                  value={detail.statistical_anomaly_score ?? "N/A"}
                  sublabel="Not proof of attack"
                />
                <MetricDisplay
                  label="Heuristic Model Conf."
                  value={detail.model_confidence ?? "N/A"}
                  sublabel="Heuristic score (not calibrated)"
                />
                <MetricDisplay
                  label="Calibrated Prob."
                  value={detail.calibrated_probability ?? "N/A"}
                  sublabel="No calibration model applied"
                />
                <MetricDisplay
                  label="Provider"
                  value={detail.provider_used || "offline"}
                  sublabel={detail.provider_used === "offline" ? "Offline deterministic proxy" : "Live LLM provider"}
                />
              </div>

              {/* AI-Generated Assessment Notice */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)]">
                    LLM Assessment Summary (Subject to Deterministic Verification)
                  </span>
                  <StatusPill label={`Mode: ${detail.baseline_mode || "P1"}`} tone="accent" />
                </div>
                <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3.5 rounded border border-[var(--sx-border-subtle)] whitespace-pre-wrap break-words">
                  {detail.summary}
                </pre>
              </div>

              {/* Claim Verification Table */}
              <div className="space-y-2">
                <div className="text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)]">
                  Deterministic Claim Verification ({(detail.claims || []).length} claims)
                </div>
                {!(detail.claims || []).length ? (
                  <div className="text-[var(--sx-muted)]">No claims extracted.</div>
                ) : (
                  <div className="space-y-2">
                    {detail.claims.map((c: any) => (
                      <div
                        key={c.id}
                        className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <span className="font-medium text-[var(--sx-text)]">{c.claim_text}</span>
                          <StatusPill
                            label={c.verification?.status || "unverifiable"}
                            tone={toneForVerification(c.verification?.status)}
                          />
                        </div>
                        <div className="text-[11px] text-[var(--sx-muted)] flex flex-wrap gap-x-3 gap-y-1">
                          <span>Category: {c.claim_category}</span>
                          <span className="tabular-nums">
                            Heuristic Conf: {c.verification?.confidence ?? "N/A"}
                          </span>
                          <span>
                            Supporting Events:{" "}
                            <span className="font-mono-tech">
                              {(c.supporting_event_ids || []).join(", ") || "none"}
                            </span>
                          </span>
                        </div>
                        {c.verification?.explanation && (
                          <div className="text-[11px] text-[var(--sx-text)]">{c.verification.explanation}</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Retrieved Channel A Evidence */}
              <div className="space-y-2">
                <div className="text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)]">
                  Retrieved Evidence Excerpts ({(detail.evidence || []).length})
                </div>
                <div className="space-y-1.5 max-h-56 overflow-y-auto">
                  {(detail.evidence || []).map((ev: any, idx: number) => (
                    <div
                      key={`${ev.event_id}-${idx}`}
                      className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-2.5 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <span className="font-mono-tech text-[var(--sx-accent)]">{ev.event_id}</span>
                        <div className="flex items-center gap-1.5">
                          <StatusPill label={`Ch ${ev.channel}`} tone="accent" />
                          <StatusPill label={ev.provenance_label} tone="neutral" />
                        </div>
                      </div>
                      <div className="font-mono-tech text-[11px] text-[var(--sx-muted)] break-all">{ev.excerpt}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Analyst Notes & Re-verify */}
              <div className="pt-3 border-t border-[var(--sx-border-subtle)] space-y-2">
                <label className="block text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)]">
                  Analyst Notes &amp; Re-Verification
                </label>
                <textarea
                  rows={2}
                  value={notesDraft !== null ? notesDraft : detail.analyst_notes || ""}
                  onChange={(e) => setNotesDraft(e.target.value)}
                  placeholder="Add analyst review notes..."
                  className="w-full px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
                />
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    disabled={verifying}
                    onClick={() => void reverifyClaims()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[var(--sx-accent)] text-white font-medium disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${verifying ? "animate-spin" : ""}`} />
                    <span>{verifying ? "Re-verifying..." : "Save Notes & Re-verify Claims"}</span>
                  </button>
                  {verifyMsg && <span className="text-[var(--sx-muted)]">{verifyMsg}</span>}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
