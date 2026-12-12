import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, RefreshCw } from "lucide-react";
import { apiFetch } from "../services/api";
import { Drawer, EmptyState, ErrorState, LoadingState, MetricDisplay, PageHeader, StatusPill } from "../components/ui";

function CopyHashButton({ value }: { value: string | null | undefined }) {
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
      title="Copy full SHA-256"
      className="inline-flex items-center gap-1 font-mono-tech text-[11px] text-[var(--sx-text)] hover:text-[var(--sx-accent)]"
    >
      <span>{value.slice(0, 16)}...</span>
      {copied ? <Check className="w-3 h-3 text-[var(--sx-low)]" /> : <Copy className="w-3 h-3" />}
    </button>
  );
}

export function EvidenceExplorerPage() {
  const [tab, setTab] = useState<"integrity" | "experiments">("integrity");
  const [datasetId, setDatasetId] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);
  const [selectedRunId, setSelectedRunId] = useState("");
  const [auditVersion, setAuditVersion] = useState<"v2.4" | "v2.5">("v2.5");
  const [lastVerifiedAt, setLastVerifiedAt] = useState<string | null>(null);

  const { data: datasets } = useQuery({
    queryKey: ["datasets"],
    queryFn: () => apiFetch<{ items: any[] }>("/datasets"),
  });

  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ["evidence-verify", datasetId],
    queryFn: async () => {
      const q = datasetId ? `?dataset_id=${datasetId}&limit=100` : "?limit=100";
      const res = await apiFetch<any>(`/events/integrity/verify${q}`);
      setLastVerifiedAt(new Date().toLocaleString());
      return res;
    },
  });

  const { data: evDetail } = useQuery({
    queryKey: ["ev-explorer-detail", selectedEvent?.event_id],
    queryFn: () => apiFetch<any>(`/events/${selectedEvent.event_id}`),
    enabled: Boolean(selectedEvent?.event_id),
  });

  const { data: evDual } = useQuery({
    queryKey: ["ev-explorer-dc", selectedEvent?.event_id],
    queryFn: () => apiFetch<any>(`/events/${selectedEvent.event_id}/dual-channel`),
    enabled: Boolean(selectedEvent?.event_id),
  });

  const { data: expRuns } = useQuery({
    queryKey: ["ev-exp-runs", auditVersion],
    queryFn: () => apiFetch<{ comparison: any[] }>(`/experiments/compare?schema_version=v2.4&exclude_legacy=true&audit_version=${auditVersion}`),
    enabled: tab === "experiments",
  });

  const activeRunId = selectedRunId || expRuns?.comparison?.[0]?.run_id || "";

  const { data: runAudit } = useQuery({
    queryKey: ["ev-run-audit", activeRunId, auditVersion],
    queryFn: () => apiFetch<any>(`/experiments/runs/${activeRunId}/audit?audit_version=${auditVersion}`),
    enabled: tab === "experiments" && Boolean(activeRunId),
  });

  const { data: runTraces } = useQuery({
    queryKey: ["ev-run-traces", activeRunId, auditVersion],
    queryFn: () => apiFetch<any>(`/experiments/runs/${activeRunId}/traces?limit=25&claim_limit=25&audit_version=${auditVersion}`),
    enabled: tab === "experiments" && Boolean(activeRunId),
  });

  const summary = data?.summary;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Evidence Explorer"
        subtitle="Cryptographic SHA-256 verification, Merkle roots, external HMAC anchors, and forensic evidence snapshot inspection."
        actions={
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => setTab("integrity")}
              className={`px-3 py-1.5 rounded border ${
                tab === "integrity"
                  ? "border-[var(--sx-accent)] bg-[var(--sx-accent-soft)] text-[var(--sx-text)] font-medium"
                  : "border-[var(--sx-border-subtle)] text-[var(--sx-muted)]"
              }`}
            >
              Event &amp; File Integrity
            </button>
            <button
              type="button"
              onClick={() => setTab("experiments")}
              className={`px-3 py-1.5 rounded border ${
                tab === "experiments"
                  ? "border-[var(--sx-accent)] bg-[var(--sx-accent-soft)] text-[var(--sx-text)] font-medium"
                  : "border-[var(--sx-border-subtle)] text-[var(--sx-muted)]"
              }`}
            >
              Experiment Snapshots &amp; Anchors
            </button>
          </div>
        }
      />

      {tab === "integrity" ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={datasetId}
                onChange={(e) => setDatasetId(e.target.value)}
                aria-label="Filter by dataset"
                className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
              >
                <option value="">All datasets</option>
                {(datasets?.items || []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => void refetch()}
                disabled={isFetching}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 bg-[var(--sx-accent)] text-white rounded font-medium disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} />
                <span>{isFetching ? "Verifying..." : "Re-verify Integrity"}</span>
              </button>
            </div>
            {lastVerifiedAt && <span className="text-[var(--sx-muted)]">Last verified: {lastVerifiedAt}</span>}
          </div>

          {isLoading ? (
            <LoadingState message="Recomputing SHA-256 digests..." />
          ) : error ? (
            <ErrorState
              title="Integrity verification failed"
              message={error instanceof Error ? error.message : "Integrity endpoint unavailable"}
              onRetry={() => void refetch()}
            />
          ) : (
            <>
              {summary && (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                    <MetricDisplay label="Checked" value={summary.total_checked} />
                    <MetricDisplay label="Verified" value={summary.verified} />
                    <MetricDisplay label="Mismatch" value={summary.mismatch} />
                    <MetricDisplay label="Malformed Hash" value={summary.malformed_hash} />
                    <MetricDisplay label="Missing Hash" value={summary.missing_hash} />
                    <MetricDisplay label="Deletion Detected" value={summary.any_deletion_detected ? "YES" : "No"} />
                  </div>
                  <div className="rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface-secondary)] px-4 py-2.5 text-xs text-[var(--sx-text)]">
                    <span className="font-medium">Trust Boundary:</span> {summary.trust_boundary_note} Integrity checks
                    confirm storage immutability, not whether the original external log was factually true.
                  </div>
                </>
              )}

              {!(data?.items || []).length ? (
                <EmptyState title="No events to verify" description="Ingest a dataset to verify SHA-256 payload integrity." />
              ) : (
                <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
                  <table className="w-full text-xs text-left border-collapse">
                    <thead>
                      <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                        <th className="px-3.5 py-2.5">Event ID</th>
                        <th className="px-3.5 py-2.5">Type</th>
                        <th className="px-3.5 py-2.5">Verification Status</th>
                        <th className="px-3.5 py-2.5">Stored SHA-256</th>
                        <th className="px-3.5 py-2.5">Recomputed SHA-256</th>
                        <th className="px-3.5 py-2.5">Malformed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((e: any) => (
                        <tr
                          key={e.event_id}
                          onClick={() => setSelectedEvent(e)}
                          className="border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)]"
                        >
                          <td className="px-3.5 py-2.5 font-mono-tech text-[11px]">{e.event_id.slice(0, 12)}</td>
                          <td className="px-3.5 py-2.5">{e.event_type}</td>
                          <td className="px-3.5 py-2.5">
                            <StatusPill
                              label={e.verification_status}
                              tone={e.verification_status === "verified" ? "low" : "critical"}
                            />
                          </td>
                          <td className="px-3.5 py-2.5">
                            <CopyHashButton value={e.stored_hash} />
                          </td>
                          <td className="px-3.5 py-2.5">
                            <CopyHashButton value={e.recomputed_hash} />
                          </td>
                          <td className="px-3.5 py-2.5">{e.is_malformed ? "Yes" : "No"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {(data?.source_file_checks?.length > 0 || data?.record_count_checks?.length > 0) && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
                  <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2">
                    <h3 className="font-editorial text-sm text-[var(--sx-text)]">Source File Integrity</h3>
                    <ul className="divide-y divide-[var(--sx-border-subtle)]">
                      {(data.source_file_checks || []).map((sf: any) => (
                        <li key={sf.source_file_id} className="py-2 flex items-center justify-between gap-2">
                          <span className="font-mono-tech truncate">{sf.filename}</span>
                          <StatusPill label={sf.status} tone={sf.status === "verified" ? "low" : "critical"} />
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2">
                    <h3 className="font-editorial text-sm text-[var(--sx-text)]">Dataset Record-Count Checks</h3>
                    <ul className="divide-y divide-[var(--sx-border-subtle)]">
                      {(data.record_count_checks || []).map((rc: any, idx: number) => (
                        <li key={idx} className="py-2 flex items-center justify-between gap-2">
                          <span className="font-mono-tech">
                            {rc.dataset_id.slice(0, 8)} ({rc.version_tag})
                          </span>
                          <span className="tabular-nums text-[var(--sx-muted)]">
                            {rc.actual_count}/{rc.expected_count}{" "}
                            {rc.deletion_detected ? "(DELETION DETECTED)" : "(OK)"}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </>
          )}
        </>
      ) : (
        /* Experiment Evidence Snapshots & Merkle/Anchor Audit */
        <div className="space-y-4 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <select
              value={activeRunId}
              onChange={(e) => setSelectedRunId(e.target.value)}
              aria-label="Select experiment run"
              className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] max-w-md"
            >
              {(expRuns?.comparison || []).map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {r.experiment_name} ({r.run_id.slice(0, 8)} — {r.baseline_mode})
                </option>
              ))}
            </select>
            <select
              value={auditVersion}
              onChange={(e) => setAuditVersion(e.target.value as "v2.4" | "v2.5")}
              aria-label="Audit ruleset"
              className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
            >
              <option value="v2.5">Audit v2.5 (Isolated A1)</option>
              <option value="v2.4">Audit v2.4 (Legacy B4)</option>
            </select>
          </div>

          {runAudit ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricDisplay label="Audit Status" value={runAudit.audit_status} />
              <MetricDisplay label="External Anchor" value={runAudit.anchor_verified ? "Verified" : "Unverified"} />
              <MetricDisplay label="Evidence Snapshots" value={runAudit.evidence_snapshot_count ?? "N/A"} />
              <MetricDisplay label="Claim Records" value={runAudit.claim_count ?? "N/A"} />
            </div>
          ) : (
            <EmptyState title="No v2.4 experiment runs found" description="Select or run an experiment in Research Lab." />
          )}

          {runAudit && (
            <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2">
              <div className="font-editorial text-sm text-[var(--sx-text)]">Merkle Roots &amp; Anchor Metadata</div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 font-mono-tech text-[11px]">
                <div>
                  <span className="text-[var(--sx-muted)]">Run Merkle Root: </span>
                  <span className="break-all">{runAudit.run_merkle_root || "N/A"}</span>
                </div>
                <div>
                  <span className="text-[var(--sx-muted)]">Evidence Root: </span>
                  <span className="break-all">{runAudit.evidence_merkle_root || "N/A"}</span>
                </div>
                <div>
                  <span className="text-[var(--sx-muted)]">Claims Root: </span>
                  <span className="break-all">{runAudit.claims_merkle_root || "N/A"}</span>
                </div>
              </div>
            </div>
          )}

          {runTraces?.evidence_snapshots && (
            <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2">
              <div className="font-editorial text-sm text-[var(--sx-text)]">
                Sample Evidence Snapshots ({runTraces.evidence_snapshots.length})
              </div>
              <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] max-h-72 overflow-auto">
                {JSON.stringify(runTraces.evidence_snapshots.slice(0, 10), null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* Forensic Event Inspection Drawer */}
      <Drawer open={Boolean(selectedEvent)} onClose={() => setSelectedEvent(null)} title="Forensic Evidence Inspection">
        {selectedEvent && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-mono-tech text-[var(--sx-text)]">{selectedEvent.event_id}</span>
              <StatusPill
                label={selectedEvent.verification_status}
                tone={selectedEvent.verification_status === "verified" ? "low" : "critical"}
              />
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Stored SHA-256</div>
              <div className="font-mono-tech text-[11px] break-all text-[var(--sx-text)]">
                {selectedEvent.stored_hash || "N/A"}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Recomputed SHA-256</div>
              <div className="font-mono-tech text-[11px] break-all text-[var(--sx-accent)]">
                {selectedEvent.recomputed_hash || "N/A"}
              </div>
            </div>
            {evDetail && (
              <>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] mb-1">Raw Payload</div>
                  <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] whitespace-pre-wrap break-all">
                    {evDetail.raw_payload}
                  </pre>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] mb-1">Normalized Fields</div>
                  <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
                    {JSON.stringify(evDetail.normalized_fields, null, 2)}
                  </pre>
                </div>
              </>
            )}
            {evDual && (
              <div>
                <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] mb-1">
                  Channel A / Channel B Isolation
                </div>
                <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
                  {JSON.stringify({ channel_a: evDual.channel_a, channel_b: evDual.channel_b }, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
