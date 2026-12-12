import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { apiFetch } from "../services/api";
import {
  DataTable,
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricDisplay,
  PageHeader,
  StatusPill,
} from "../components/ui";

interface AuditLogEntry {
  id: string;
  user_id: string | null;
  actor_username: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
  prev_hash: string | null;
  entry_hash: string;
  created_at: string;
}

interface AuditLogsResponse {
  total: number;
  unfiltered_total: number;
  security_event_count: number;
  latest_created_at: string | null;
  facets: {
    actions: string[];
    resource_types: string[];
    actors: { id: string; username: string }[];
  };
  items: AuditLogEntry[];
}

interface ChainVerificationResult {
  checked_entries: number;
  valid: boolean;
  broken_links: unknown[];
  hash_mismatches: unknown[];
  head_entry_hash: string | null;
  verification_scope: string;
  note: string;
}

const ACTION_DESCRIPTIONS: Record<string, string> = {
  "user.login": "Authenticated user session initiated and access/refresh cookies issued.",
  "user.logout": "Authenticated user session terminated and auth cookies cleared.",
  "user.register": "New user account registered and assigned initial RBAC role.",
  "model.train": "Detection model trained and registered as a new ModelVersion.",
  "investigation.create": "AI investigation executed and persisted with evidence references.",
  "dataset.upload": "Dataset metadata registered in the research catalog.",
  "ingestion.complete": "Log ingestion job completed and normalized events persisted.",
};

function describeAction(action: string, resourceType: string): string {
  return ACTION_DESCRIPTIONS[action] || `Recorded '${action}' operation on '${resourceType}'.`;
}

export function AuditLogsPage() {
  const [search, setSearch] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [resourceFilter, setResourceFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [selectedEntry, setSelectedEntry] = useState<AuditLogEntry | null>(null);
  const [verifyRequested, setVerifyRequested] = useState(false);

  const queryParams = new URLSearchParams();
  queryParams.set("limit", String(limit));
  queryParams.set("offset", String(offset));
  if (search.trim()) queryParams.set("search", search.trim());
  if (actionFilter) queryParams.set("action", actionFilter);
  if (resourceFilter) queryParams.set("resource_type", resourceFilter);
  if (actorFilter) queryParams.set("user_id", actorFilter);
  if (dateFrom) queryParams.set("date_from", `${dateFrom}T00:00:00`);
  if (dateTo) queryParams.set("date_to", `${dateTo}T23:59:59`);

  const {
    data,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ["audit-logs", limit, offset, search, actionFilter, resourceFilter, actorFilter, dateFrom, dateTo],
    queryFn: () => apiFetch<AuditLogsResponse>(`/auth/audit-logs?${queryParams.toString()}`),
  });

  const {
    data: chainResult,
    isFetching: verifyingChain,
    error: chainError,
    refetch: runChainVerify,
  } = useQuery({
    queryKey: ["audit-chain-verify"],
    queryFn: () => apiFetch<ChainVerificationResult>("/auth/audit-logs/verify-chain"),
    enabled: verifyRequested,
  });

  const hasActiveFilters = Boolean(search || actionFilter || resourceFilter || actorFilter || dateFrom || dateTo);

  const clearFilters = () => {
    setSearch("");
    setActionFilter("");
    setResourceFilter("");
    setActorFilter("");
    setDateFrom("");
    setDateTo("");
    setOffset(0);
  };

  const handleVerifyChain = () => {
    if (!verifyRequested) {
      setVerifyRequested(true);
    } else {
      void runChainVerify();
    }
  };

  const items = data?.items || [];
  const totalFiltered = data?.total ?? 0;
  const pageStart = totalFiltered === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + items.length, totalFiltered);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit Logs"
        subtitle="Immutable, append-only SHA-256 hash-chained operational and authentication audit trail. Internal hash chaining provides tamper-evidence, not tamper-proof guarantees."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill label="Read-Only / Append-Only" tone="neutral" />
            <button
              type="button"
              onClick={handleVerifyChain}
              disabled={verifyingChain}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[var(--sx-accent)] text-white disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              {verifyingChain ? "Verifying Chain..." : "Verify Hash Chain"}
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricDisplay
          label="Total Audit Events"
          value={data ? data.unfiltered_total : "N/A"}
          sublabel={hasActiveFilters && data ? `${data.total} matching filters` : "Persisted in audit_logs"}
        />
        <MetricDisplay
          label="Auth / Security Events"
          value={data ? data.security_event_count : "N/A"}
          sublabel="user.login, user.logout, user.register"
        />
        <MetricDisplay
          label="Hash-Chain Check"
          value={
            chainResult
              ? chainResult.valid
                ? `Valid (${chainResult.checked_entries})`
                : `Mismatch (${chainResult.broken_links.length + chainResult.hash_mismatches.length})`
              : "Not Checked"
          }
          sublabel="Internal SHA-256 chain (distinct from HMAC anchors)"
        />
        <MetricDisplay
          label="Latest Activity"
          value={data?.latest_created_at ? new Date(data.latest_created_at).toLocaleDateString() : "N/A"}
          sublabel={data?.latest_created_at ? new Date(data.latest_created_at).toLocaleTimeString() : "No records"}
        />
      </div>

      {chainError && (
        <ErrorState
          title="Hash-chain verification failed"
          message={chainError instanceof Error ? chainError.message : "Unable to verify audit hash chain"}
        />
      )}

      {chainResult && (
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="font-medium text-[var(--sx-text)]">Internal SHA-256 Hash-Chain Verification</span>
              <StatusPill
                label={chainResult.valid ? "Consistent" : "Inconsistency Detected"}
                tone={chainResult.valid ? "low" : "critical"}
              />
            </div>
            {chainResult.head_entry_hash && (
              <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]">
                Head: {chainResult.head_entry_hash.slice(0, 16)}...
              </span>
            )}
          </div>
          <p className="text-[var(--sx-muted)]">{chainResult.note}</p>
        </div>
      )}

      {/* Filters */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3 text-xs">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5">
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setOffset(0);
            }}
            placeholder="Search action, actor, resource, IP, hash..."
            className="lg:col-span-2 px-3 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          />
          <select
            value={actorFilter}
            onChange={(e) => {
              setActorFilter(e.target.value);
              setOffset(0);
            }}
            aria-label="Filter by actor"
            className="px-2.5 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Actors</option>
            {(data?.facets?.actors || []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.username}
              </option>
            ))}
          </select>
          <select
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setOffset(0);
            }}
            aria-label="Filter by action"
            className="px-2.5 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Event Types</option>
            {(data?.facets?.actions || []).map((act) => (
              <option key={act} value={act}>
                {act}
              </option>
            ))}
          </select>
          <select
            value={resourceFilter}
            onChange={(e) => {
              setResourceFilter(e.target.value);
              setOffset(0);
            }}
            aria-label="Filter by resource category"
            className="px-2.5 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Categories</option>
            {(data?.facets?.resource_types || []).map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>
          <div className="flex items-center gap-1.5">
            <input
              type="date"
              value={dateFrom}
              onChange={(e) => {
                setDateFrom(e.target.value);
                setOffset(0);
              }}
              aria-label="Date from"
              className="w-full px-2 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
            />
            <input
              type="date"
              value={dateTo}
              onChange={(e) => {
                setDateTo(e.target.value);
                setOffset(0);
              }}
              aria-label="Date to"
              className="w-full px-2 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--sx-muted)]">
          <span>
            Note: SentinelX `audit_logs` records completed audited operations (no separate failure status column is stored).
          </span>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="px-2.5 py-1 rounded border border-[var(--sx-border)] text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)]"
            >
              Clear Filters
            </button>
          )}
        </div>
      </div>

      {/* Table */}
      {isLoading ? (
        <LoadingState message="Loading persisted audit logs..." />
      ) : error ? (
        <ErrorState
          title="Unable to load audit logs"
          message={error instanceof Error ? error.message : "Audit API request failed"}
          onRetry={() => void refetch()}
        />
      ) : items.length === 0 ? (
        <EmptyState
          title="No matching audit records"
          description="No persisted audit events match the current filter criteria."
          action={
            hasActiveFilters ? (
              <button
                type="button"
                onClick={clearFilters}
                className="px-3 py-1.5 rounded border border-[var(--sx-border)] text-xs text-[var(--sx-text)]"
              >
                Reset Filters
              </button>
            ) : undefined
          }
        />
      ) : (
        <>
          <DataTable
            rowKey={(r) => r.id}
            onRowClick={(r) => setSelectedEntry(r)}
            rows={items}
            columns={[
              {
                key: "created_at",
                header: "Timestamp",
                render: (r) => (
                  <span className="whitespace-nowrap font-mono-tech text-[11px] text-[var(--sx-muted)]">
                    {new Date(r.created_at).toLocaleString()}
                  </span>
                ),
              },
              {
                key: "actor",
                header: "Actor",
                render: (r) => (
                  <span className="font-medium text-[var(--sx-text)]">
                    {r.actor_username || (r.user_id ? r.user_id.slice(0, 8) : "System")}
                  </span>
                ),
              },
              {
                key: "action",
                header: "Action",
                render: (r) => (
                  <StatusPill
                    label={r.action}
                    tone={r.action.startsWith("user.") ? "accent" : "neutral"}
                  />
                ),
              },
              {
                key: "resource_type",
                header: "Category",
                render: (r) => <span className="font-mono-tech text-[11px]">{r.resource_type}</span>,
              },
              {
                key: "resource_id",
                header: "Resource ID",
                render: (r) => (
                  <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]">
                    {r.resource_id ? r.resource_id.slice(0, 12) : "—"}
                  </span>
                ),
              },
              {
                key: "ip_address",
                header: "IP Address",
                render: (r) => (
                  <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]">
                    {r.ip_address || "—"}
                  </span>
                ),
              },
              {
                key: "entry_hash",
                header: "Entry Hash",
                render: (r) => (
                  <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]" title={r.entry_hash}>
                    {r.entry_hash.slice(0, 12)}...
                  </span>
                ),
              },
            ]}
          />

          {/* Pagination */}
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[var(--sx-muted)]">
            <div>
              Showing <span className="text-[var(--sx-text)] font-medium">{pageStart}–{pageEnd}</span> of{" "}
              <span className="text-[var(--sx-text)] font-medium">{totalFiltered}</span> records
            </div>
            <div className="flex items-center gap-2">
              <select
                value={limit}
                onChange={(e) => {
                  setLimit(Number(e.target.value));
                  setOffset(0);
                }}
                aria-label="Rows per page"
                className="px-2 py-1 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-text)]"
              >
                <option value={25}>25 / page</option>
                <option value={50}>50 / page</option>
                <option value={100}>100 / page</option>
              </select>
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - limit))}
                className="px-3 py-1 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-text)] disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={offset + limit >= totalFiltered}
                onClick={() => setOffset(offset + limit)}
                className="px-3 py-1 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-text)] disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}

      {/* Detail Drawer */}
      <Drawer
        open={Boolean(selectedEntry)}
        onClose={() => setSelectedEntry(null)}
        title="Audit Event Details"
      >
        {selectedEntry && (
          <div className="space-y-4 text-xs">
            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <StatusPill label={selectedEntry.action} tone="accent" />
                <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]">
                  {new Date(selectedEntry.created_at).toLocaleString()}
                </span>
              </div>
              <p className="text-[var(--sx-text)] pt-1">
                {describeAction(selectedEntry.action, selectedEntry.resource_type)}
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)] font-medium">
                Event Metadata
              </div>
              <dl className="grid grid-cols-3 gap-2 rounded border border-[var(--sx-border-subtle)] p-3">
                <dt className="text-[var(--sx-muted)]">Event ID</dt>
                <dd className="col-span-2 font-mono-tech break-all text-[var(--sx-text)]">{selectedEntry.id}</dd>

                <dt className="text-[var(--sx-muted)]">Actor</dt>
                <dd className="col-span-2 text-[var(--sx-text)]">
                  {selectedEntry.actor_username || "Unknown"}{" "}
                  {selectedEntry.user_id && (
                    <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]">
                      ({selectedEntry.user_id})
                    </span>
                  )}
                </dd>

                <dt className="text-[var(--sx-muted)]">Resource Type</dt>
                <dd className="col-span-2 font-mono-tech text-[var(--sx-text)]">{selectedEntry.resource_type}</dd>

                <dt className="text-[var(--sx-muted)]">Resource ID</dt>
                <dd className="col-span-2 font-mono-tech break-all text-[var(--sx-text)]">
                  {selectedEntry.resource_id || "—"}
                </dd>

                <dt className="text-[var(--sx-muted)]">IP Address</dt>
                <dd className="col-span-2 font-mono-tech text-[var(--sx-text)]">
                  {selectedEntry.ip_address || "Not recorded"}
                </dd>
              </dl>
            </div>

            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)] font-medium">
                Hash-Chain Integrity Reference
              </div>
              <div className="rounded border border-[var(--sx-border-subtle)] p-3 space-y-2 font-mono-tech text-[11px]">
                <div>
                  <div className="text-[var(--sx-muted)]">Entry Hash (SHA-256)</div>
                  <div className="break-all text-[var(--sx-text)]">{selectedEntry.entry_hash}</div>
                </div>
                <div>
                  <div className="text-[var(--sx-muted)]">Previous Entry Hash</div>
                  <div className="break-all text-[var(--sx-text)]">{selectedEntry.prev_hash || "GENESIS"}</div>
                </div>
                <p className="font-sans text-[11px] text-[var(--sx-muted)] pt-1">
                  Internal SHA-256 hash chaining detects sequential DB tampering but is distinct from external
                  HMAC-signed integrity anchoring (`integrity_anchors.jsonl`).
                </p>
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-[0.1em] text-[var(--sx-muted)] font-medium">
                Event Context (`details_json`)
              </div>
              <pre className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 font-mono-tech text-[11px] overflow-x-auto text-[var(--sx-text)]">
                {JSON.stringify(selectedEntry.details || {}, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
