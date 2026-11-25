import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

export function LogExplorerPage() {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data } = useQuery({
    queryKey: ["events", search, severity],
    queryFn: () => {
      const params = new URLSearchParams();
      if (search) params.set("search", search);
      if (severity) params.set("severity", severity);
      return apiFetch<{ total: number; items: any[] }>(`/events?${params.toString()}`);
    },
  });

  const { data: detail } = useQuery({
    queryKey: ["event-detail", selectedId],
    queryFn: () => apiFetch<any>(`/events/${selectedId}`),
    enabled: Boolean(selectedId),
  });

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Log Explorer</h1>
        <p className="text-xs text-slate-500 mt-1">Inspect normalized events, raw payloads, and SHA-256 integrity hashes.</p>
      </div>

      <div className="flex gap-3">
        <input
          type="text"
          placeholder="Search IP, message, event type..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="px-3 py-1.5 border border-slate-300 rounded text-xs w-72 bg-white"
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-1.5 border border-slate-300 rounded text-xs bg-white"
        >
          <option value="">All severities</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2">Event Type</th>
                <th>Source IP</th>
                <th>Dst Port</th>
                <th>Severity</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {(data?.items || []).map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => setSelectedId(ev.id)}
                  className={`border-b border-slate-100 cursor-pointer hover:bg-slate-50 ${
                    selectedId === ev.id ? "bg-slate-100" : ""
                  }`}
                >
                  <td className="py-2 font-medium">{ev.event_type}</td>
                  <td className="font-mono">{ev.source_ip || "-"}</td>
                  <td>{ev.destination_port ?? "-"}</td>
                  <td>{ev.severity}</td>
                  <td className="truncate max-w-xs">{ev.event_message || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 text-xs space-y-3">
          <h2 className="text-sm font-semibold">Event Detail</h2>
          {!detail ? (
            <div className="text-slate-500">Select an event to inspect raw vs normalized fields.</div>
          ) : (
            <>
              <div>
                <div className="text-slate-500">Integrity SHA-256</div>
                <div className="font-mono break-all text-[11px]">{detail.integrity_hash}</div>
              </div>
              <div>
                <div className="text-slate-500">Raw Payload</div>
                <pre className="bg-slate-50 p-2 rounded border border-slate-200 overflow-x-auto text-[11px]">
                  {detail.raw_payload}
                </pre>
              </div>
              <div>
                <div className="text-slate-500">Normalized Fields</div>
                <pre className="bg-slate-50 p-2 rounded border border-slate-200 overflow-x-auto text-[11px]">
                  {JSON.stringify(detail.normalized_fields, null, 2)}
                </pre>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
