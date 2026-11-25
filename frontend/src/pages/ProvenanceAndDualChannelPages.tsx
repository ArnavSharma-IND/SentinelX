import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

export function ProvenancePage() {
  const { data: events } = useQuery({
    queryKey: ["events-prov"],
    queryFn: () => apiFetch<{ items: any[] }>("/events?limit=20"),
  });
  const [selectedEventId, setSelectedEventId] = useState<string>("");
  const activeId = selectedEventId || events?.items?.[0]?.id || "";

  const { data: prov } = useQuery({
    queryKey: ["provenance", activeId],
    queryFn: () => apiFetch<{ records: any[] }>(`/provenance/${activeId}`),
    enabled: Boolean(activeId),
  });

  const { data: policies } = useQuery({
    queryKey: ["provenance-policies"],
    queryFn: () => apiFetch<{ items: any[] }>("/provenance/policies"),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Provenance Analysis</h1>
        <p className="text-xs text-slate-500 mt-1">
          Field-level origin attribution, trust classification, and policy routing (syntactic structure != trust).
        </p>
      </div>

      <div className="flex items-center gap-3 text-xs">
        <span className="font-medium text-slate-700">Inspect Event:</span>
        <select
          value={activeId}
          onChange={(e) => setSelectedEventId(e.target.value)}
          className="px-3 py-1.5 border border-slate-300 rounded bg-white"
        >
          {(events?.items || []).map((ev) => (
            <option key={ev.id} value={ev.id}>
              {ev.event_type} — {ev.source_ip || ev.id.slice(0, 8)}
            </option>
          ))}
        </select>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Field</th>
              <th>Provenance Category</th>
              <th>Source Attribution</th>
              <th>Trust Level</th>
              <th>Channel</th>
              <th>Validation</th>
            </tr>
          </thead>
          <tbody>
            {(prov?.records || []).map((r) => (
              <tr key={r.id} className="border-b border-slate-100">
                <td className="py-2 font-mono font-medium">{r.field_name}</td>
                <td>{r.provenance_category}</td>
                <td className="font-mono text-[11px]">{r.source_attribution}</td>
                <td>{r.trust_level}</td>
                <td className="font-medium">{r.channel_assignment}</td>
                <td>{r.validation_status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 text-xs">
        <h2 className="text-sm font-semibold mb-2">Active Provenance Policies</h2>
        <pre className="bg-slate-50 p-3 rounded border border-slate-200 overflow-x-auto">
          {JSON.stringify(policies?.items || [], null, 2)}
        </pre>
      </div>
    </div>
  );
}

export function DualChannelPage() {
  const { data: events } = useQuery({
    queryKey: ["events-dc"],
    queryFn: () => apiFetch<{ items: any[] }>("/events?limit=20"),
  });
  const [selectedEventId, setSelectedEventId] = useState<string>("");
  const activeId = selectedEventId || events?.items?.[0]?.id || "";

  const { data: dc } = useQuery({
    queryKey: ["dual-channel", activeId],
    queryFn: () => apiFetch<any>(`/events/${activeId}/dual-channel`),
    enabled: Boolean(activeId),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Dual-Channel Inspector</h1>
        <p className="text-xs text-slate-500 mt-1">
          Channel A (validated structured evidence) vs Channel B (isolated untrusted text) and Controlled Information Flow.
        </p>
      </div>

      <select
        value={activeId}
        onChange={(e) => setSelectedEventId(e.target.value)}
        className="px-3 py-1.5 border border-slate-300 rounded bg-white text-xs"
      >
        {(events?.items || []).map((ev) => (
          <option key={ev.id} value={ev.id}>
            {ev.event_type} — {ev.source_ip || ev.id.slice(0, 8)}
          </option>
        ))}
      </select>

      {dc && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
            <h2 className="text-sm font-semibold text-slate-900">Channel A — Structured Evidence</h2>
            <pre className="bg-slate-50 p-3 rounded border border-slate-200 overflow-x-auto">
              {JSON.stringify(dc.channel_a.structured_features, null, 2)}
            </pre>
          </div>
          <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
            <h2 className="text-sm font-semibold text-slate-900">
              Channel B — Untrusted Text (Contamination: {dc.channel_b.contamination_score})
            </h2>
            <pre className="bg-slate-50 p-3 rounded border border-slate-200 overflow-x-auto">
              {JSON.stringify(dc.channel_b, null, 2)}
            </pre>
          </div>
          <div className="lg:col-span-2 bg-white border border-slate-200 rounded-lg p-4 space-y-2">
            <h2 className="text-sm font-semibold text-slate-900">Controlled Information Flow Gate</h2>
            <pre className="bg-slate-50 p-3 rounded border border-slate-200 overflow-x-auto">
              {JSON.stringify({ controlled_flow: dc.controlled_flow, blocked_fields: dc.blocked_fields }, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
