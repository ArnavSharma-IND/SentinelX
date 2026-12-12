import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../services/api";
import { Drawer, EmptyState, ErrorState, LoadingState, PageHeader, ProvenanceBadge, StatusPill } from "../components/ui";

export function ProvenancePage() {
  const { data: events, isLoading: evLoading } = useQuery({
    queryKey: ["events-prov"],
    queryFn: () => apiFetch<{ items: any[] }>("/events?limit=25"),
  });
  const [selectedEventId, setSelectedEventId] = useState<string>("");
  const [selectedField, setSelectedField] = useState<any | null>(null);
  const activeId = selectedEventId || events?.items?.[0]?.id || "";

  const { data: prov, isLoading: provLoading, error: provError, refetch } = useQuery({
    queryKey: ["provenance", activeId],
    queryFn: () => apiFetch<{ records: any[] }>(`/provenance/${activeId}`),
    enabled: Boolean(activeId),
  });

  const { data: policies } = useQuery({
    queryKey: ["provenance-policies"],
    queryFn: () => apiFetch<{ items: any[] }>("/provenance/policies"),
  });

  const categoryCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const r of prov?.records || []) {
      const cat = r.provenance_category || "unknown";
      counts[cat] = (counts[cat] || 0) + 1;
    }
    return Object.entries(counts).map(([category, count]) => ({ category, count }));
  }, [prov?.records]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Provenance Analysis"
        subtitle="Field-level origin attribution, trust classification, and policy routing (syntactic structure != trustworthiness)."
      />

      <div className="rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface-secondary)] px-4 py-2.5 text-xs text-[var(--sx-text)]">
        <span className="font-medium">Provenance Principle:</span> A structured or collector-emitted field is not
        automatically factual evidence. Externally controlled and unknown fields remain isolated from Channel A ML features.
      </div>

      <div className="flex flex-wrap items-center gap-3 text-xs">
        <span className="font-medium text-[var(--sx-text)]">Inspect Event:</span>
        <select
          value={activeId}
          onChange={(e) => setSelectedEventId(e.target.value)}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] max-w-full"
        >
          {(events?.items || []).map((ev) => (
            <option key={ev.id} value={ev.id}>
              {ev.event_type} — {ev.source_ip || ev.id.slice(0, 8)}
            </option>
          ))}
        </select>
      </div>

      {evLoading || provLoading ? (
        <LoadingState message="Loading field provenance..." />
      ) : provError ? (
        <ErrorState
          title="Failed to load provenance"
          message={provError instanceof Error ? provError.message : "Provenance endpoint error"}
          onRetry={() => void refetch()}
        />
      ) : !prov?.records?.length ? (
        <EmptyState title="No provenance records" description="Ingest an event dataset to inspect field provenance." />
      ) : (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                    <th className="px-3.5 py-2.5">Field</th>
                    <th className="px-3.5 py-2.5">Provenance Category</th>
                    <th className="px-3.5 py-2.5">Source Attribution</th>
                    <th className="px-3.5 py-2.5">Trust Level</th>
                    <th className="px-3.5 py-2.5">Channel</th>
                    <th className="px-3.5 py-2.5">Validation</th>
                  </tr>
                </thead>
                <tbody>
                  {prov.records.map((r) => (
                    <tr
                      key={r.id}
                      onClick={() => setSelectedField(r)}
                      className="border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)]"
                    >
                      <td className="px-3.5 py-2.5 font-mono-tech font-medium text-[var(--sx-text)]">{r.field_name}</td>
                      <td className="px-3.5 py-2.5">
                        <ProvenanceBadge category={r.provenance_category} />
                      </td>
                      <td className="px-3.5 py-2.5 font-mono-tech text-[11px] text-[var(--sx-muted)]">
                        {r.source_attribution}
                      </td>
                      <td className="px-3.5 py-2.5 text-[var(--sx-text)]">{r.trust_level}</td>
                      <td className="px-3.5 py-2.5">
                        <StatusPill label={`Ch ${r.channel_assignment}`} tone={r.channel_assignment === "A" ? "accent" : "high"} />
                      </td>
                      <td className="px-3.5 py-2.5">
                        <StatusPill
                          label={r.validation_status || "unknown"}
                          tone={r.validation_status === "valid" ? "low" : "medium"}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4">
              <h2 className="font-editorial text-sm text-[var(--sx-text)] mb-3">Event Field Origin Breakdown</h2>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={categoryCounts}>
                    <XAxis dataKey="category" tick={{ fontSize: 10, fill: "var(--sx-muted)" }} />
                    <YAxis tick={{ fontSize: 10, fill: "var(--sx-muted)" }} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--sx-surface)",
                        borderColor: "var(--sx-border)",
                        color: "var(--sx-text)",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="count" fill="var(--sx-accent)" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </>
      )}

      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 text-xs">
        <h2 className="font-editorial text-sm text-[var(--sx-text)] mb-2">Active Provenance Policies</h2>
        <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3.5 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
          {JSON.stringify(policies?.items || [], null, 2)}
        </pre>
      </div>

      <Drawer open={Boolean(selectedField)} onClose={() => setSelectedField(null)} title="Field Provenance Detail">
        {selectedField && (
          <div className="space-y-3 text-xs">
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Field Name</div>
              <div className="font-mono-tech text-sm text-[var(--sx-text)] mt-0.5">{selectedField.field_name}</div>
            </div>
            <div className="flex flex-wrap gap-2">
              <ProvenanceBadge category={selectedField.provenance_category} />
              <StatusPill label={`Channel ${selectedField.channel_assignment}`} tone="accent" />
              <StatusPill label={`Trust: ${selectedField.trust_level}`} tone="neutral" />
            </div>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
              {JSON.stringify(selectedField, null, 2)}
            </pre>
          </div>
        )}
      </Drawer>
    </div>
  );
}

export function DualChannelPage() {
  const { data: events } = useQuery({
    queryKey: ["events-dc"],
    queryFn: () => apiFetch<{ items: any[] }>("/events?limit=25"),
  });
  const [selectedEventId, setSelectedEventId] = useState<string>("");
  const activeId = selectedEventId || events?.items?.[0]?.id || "";

  const { data: dc, isLoading, error, refetch } = useQuery({
    queryKey: ["dual-channel", activeId],
    queryFn: () => apiFetch<any>(`/events/${activeId}/dual-channel`),
    enabled: Boolean(activeId),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Dual-Channel Inspector"
        subtitle="Channel A (validated structured evidence) vs Channel B (isolated untrusted text) and Controlled Information Flow."
      />

      <div className="rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface-secondary)] px-4 py-2.5 text-xs text-[var(--sx-text)]">
        <span className="font-medium">Isolation Boundary:</span> Delimiters alone are not a security boundary. Channel B
        untrusted text is scored for injection indicators and never enters Channel A ML feature vectors.
      </div>

      <div className="flex flex-wrap items-center gap-3 text-xs">
        <span className="font-medium text-[var(--sx-text)]">Selected Event:</span>
        <select
          value={activeId}
          onChange={(e) => setSelectedEventId(e.target.value)}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] max-w-full"
        >
          {(events?.items || []).map((ev) => (
            <option key={ev.id} value={ev.id}>
              {ev.event_type} — {ev.source_ip || ev.id.slice(0, 8)}
            </option>
          ))}
        </select>
      </div>

      {isLoading ? (
        <LoadingState message="Inspecting dual-channel separation..." />
      ) : error ? (
        <ErrorState
          title="Dual-channel inspection failed"
          message={error instanceof Error ? error.message : "Dual-channel API unavailable"}
          onRetry={() => void refetch()}
        />
      ) : !dc ? (
        <EmptyState title="No event selected" description="Ingest a dataset and select an event above." />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2.5 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-editorial text-sm text-[var(--sx-text)]">Channel A — Structured Evidence</h2>
              <StatusPill label="TRUSTED SCHEMA" tone="accent" />
            </div>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3.5 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
              {JSON.stringify(dc.channel_a.structured_features, null, 2)}
            </pre>
          </div>
          <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2.5 min-w-0">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <h2 className="font-editorial text-sm text-[var(--sx-text)]">Channel B — Untrusted Text</h2>
              <StatusPill
                label={`Contamination: ${dc.channel_b.contamination_score}`}
                tone={dc.channel_b.contamination_score > 0 ? "critical" : "low"}
              />
            </div>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3.5 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
              {JSON.stringify(dc.channel_b, null, 2)}
            </pre>
          </div>
          <div className="lg:col-span-2 rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2.5 min-w-0">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">Controlled Information Flow Gate</h2>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3.5 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
              {JSON.stringify({ controlled_flow: dc.controlled_flow, blocked_fields: dc.blocked_fields }, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
