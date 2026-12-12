import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowDownUp, ChevronLeft, ChevronRight } from "lucide-react";
import { apiFetch } from "../services/api";
import {
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricDisplay,
  PageHeader,
  ProvenanceBadge,
  SeverityIndicator,
  StatusPill,
} from "../components/ui";

const PAGE_SIZE = 25;

export function LogExplorerPage() {
  const [datasetId, setDatasetId] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [sortAsc, setSortAsc] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data: datasets } = useQuery({
    queryKey: ["datasets"],
    queryFn: () => apiFetch<{ items: any[] }>("/datasets"),
  });

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["events", datasetId, search, severity, offset],
    queryFn: () => {
      const params = new URLSearchParams();
      if (datasetId) params.set("dataset_id", datasetId);
      if (search) params.set("search", search);
      if (severity) params.set("severity", severity);
      params.set("limit", String(PAGE_SIZE));
      params.set("offset", String(offset));
      return apiFetch<{ total: number; items: any[] }>(`/events?${params.toString()}`);
    },
  });

  const { data: detail, isLoading: detailLoading } = useQuery({
    queryKey: ["event-detail", selectedId],
    queryFn: () => apiFetch<any>(`/events/${selectedId}`),
    enabled: Boolean(selectedId),
  });

  const { data: prov } = useQuery({
    queryKey: ["event-prov-drawer", selectedId],
    queryFn: () => apiFetch<{ records: any[] }>(`/provenance/${selectedId}`),
    enabled: Boolean(selectedId),
  });

  const sortedItems = useMemo(() => {
    const list = [...(data?.items || [])];
    list.sort((a, b) => {
      const ta = a.timestamp || "";
      const tb = b.timestamp || "";
      return sortAsc ? ta.localeCompare(tb) : tb.localeCompare(ta);
    });
    return list;
  }, [data?.items, sortAsc]);

  const total = data?.total ?? 0;
  const pageNum = Math.floor(offset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-5">
      <PageHeader
        title="Log Explorer"
        subtitle="Inspect persisted security events, raw payloads, normalized fields, and SHA-256 integrity hashes."
      />

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
        <MetricDisplay label="Matching Events" value={data ? total : "N/A"} />
        <MetricDisplay label="Current Page" value={`${pageNum} / ${totalPages}`} />
        <MetricDisplay label="Showing Rows" value={sortedItems.length} />
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 text-xs">
        <select
          value={datasetId}
          onChange={(e) => {
            setDatasetId(e.target.value);
            setOffset(0);
          }}
          aria-label="Filter by dataset"
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] max-w-xs"
        >
          <option value="">All Datasets</option>
          {(datasets?.items || []).map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>

        <input
          type="search"
          placeholder="Search IP, message, event type..."
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setOffset(0);
          }}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] w-64 max-w-full"
        />

        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setOffset(0);
          }}
          aria-label="Filter by severity"
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
        >
          <option value="">All Severities</option>
          <option value="info">Info</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>

        <button
          type="button"
          onClick={() => setSortAsc((s) => !s)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)]"
        >
          <ArrowDownUp className="w-3.5 h-3.5" />
          <span>Timestamp: {sortAsc ? "Oldest" : "Newest"}</span>
        </button>
      </div>

      {isLoading ? (
        <LoadingState message="Loading security events..." />
      ) : error ? (
        <ErrorState
          title="Failed to load events"
          message={error instanceof Error ? error.message : "Events endpoint unavailable."}
          onRetry={() => void refetch()}
        />
      ) : sortedItems.length === 0 ? (
        <EmptyState
          title="No matching events"
          description="Try clearing filters or ingest a supported log dataset in Data Ingestion."
        />
      ) : (
        <>
          <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                  <th className="px-3.5 py-2.5">Timestamp</th>
                  <th className="px-3.5 py-2.5">Event Type</th>
                  <th className="px-3.5 py-2.5">Source IP</th>
                  <th className="px-3.5 py-2.5">Dst IP : Port</th>
                  <th className="px-3.5 py-2.5">Severity</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5">Message</th>
                </tr>
              </thead>
              <tbody>
                {sortedItems.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedId(ev.id)}
                    className={`border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)] ${
                      selectedId === ev.id ? "bg-[var(--sx-accent-soft)]" : ""
                    }`}
                  >
                    <td className="px-3.5 py-2.5 font-mono-tech text-[11px] text-[var(--sx-muted)] whitespace-nowrap">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : "N/A"}
                    </td>
                    <td className="px-3.5 py-2.5 font-medium text-[var(--sx-text)]">{ev.event_type}</td>
                    <td className="px-3.5 py-2.5 font-mono-tech text-[var(--sx-text)]">{ev.source_ip || "N/A"}</td>
                    <td className="px-3.5 py-2.5 font-mono-tech text-[var(--sx-muted)]">
                      {ev.destination_ip || "N/A"}:{ev.destination_port ?? "N/A"}
                    </td>
                    <td className="px-3.5 py-2.5">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="px-3.5 py-2.5">
                      <StatusPill
                        label={ev.is_malformed ? "Malformed" : "Parsed"}
                        tone={ev.is_malformed ? "high" : "low"}
                      />
                    </td>
                    <td className="px-3.5 py-2.5 truncate max-w-xs text-[var(--sx-muted)]">
                      {ev.event_message || "N/A"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-xs text-[var(--sx-muted)]">
            <span>
              Showing {offset + 1}–{Math.min(offset + sortedItems.length, total)} of {total}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] disabled:opacity-40"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </button>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset((o) => o + PAGE_SIZE)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] disabled:opacity-40"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </>
      )}

      <Drawer open={Boolean(selectedId)} onClose={() => setSelectedId(null)} title="Event Inspection">
        {detailLoading || !detail ? (
          <LoadingState message="Loading event details..." />
        ) : (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Event ID</div>
                <div className="font-mono-tech text-[11px] break-all text-[var(--sx-text)] mt-0.5">{detail.id}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Timestamp</div>
                <div className="font-mono-tech text-[11px] text-[var(--sx-text)] mt-0.5">
                  {detail.timestamp || "N/A"}
                </div>
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Integrity SHA-256</div>
              <div className="font-mono-tech text-[11px] break-all text-[var(--sx-accent)] mt-0.5">
                {detail.integrity_hash || "N/A"}
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] mb-1">
                Raw Payload (Untrusted Source Record)
              </div>
              <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto whitespace-pre-wrap break-all">
                {detail.raw_payload || "N/A"}
              </pre>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] mb-1">
                Normalized Fields (Schema Output)
              </div>
              <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
                {JSON.stringify(detail.normalized_fields || {}, null, 2)}
              </pre>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] mb-1.5">
                Field-Level Provenance ({prov?.records?.length ?? 0} fields)
              </div>
              {!prov?.records?.length ? (
                <div className="text-[var(--sx-muted)]">No provenance records returned for this event.</div>
              ) : (
                <div className="space-y-1.5">
                  {prov.records.map((r) => (
                    <div
                      key={r.id}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)]"
                    >
                      <span className="font-mono-tech text-[11px] text-[var(--sx-text)]">{r.field_name}</span>
                      <div className="flex items-center gap-1.5">
                        <ProvenanceBadge category={r.provenance_category} />
                        <StatusPill label={`Ch ${r.channel_assignment}`} tone="neutral" />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
