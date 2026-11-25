import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../services/api";

interface OverviewStats {
  total_events: number;
  processed_datasets: number;
  suspicious_events: number;
  injection_indicators: number;
  total_investigations: number;
  unsupported_claims: number;
  provenance_distribution: { category: string; count: number }[];
  recent_investigations: {
    id: string;
    title: string;
    confidence_tier: string;
    evidence_support_score: number;
    created_at: string;
  }[];
  recent_experiment_runs: {
    id: string;
    experiment_id: string;
    status: string;
    started_at: string | null;
  }[];
}

export function OverviewPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ["overview-stats"],
    queryFn: () => apiFetch<OverviewStats>("/overview/stats"),
  });

  if (isLoading) return <div className="text-sm text-slate-500">Loading platform overview...</div>;
  if (error || !data) return <div className="text-sm text-red-600">Failed to load overview metrics.</div>;

  const cards = [
    { label: "Total Ingested Events", value: data.total_events },
    { label: "Processed Datasets", value: data.processed_datasets },
    { label: "Suspicious Events (ML)", value: data.suspicious_events },
    { label: "Injection Indicators", value: data.injection_indicators },
    { label: "AI Investigations", value: data.total_investigations },
    { label: "Unsupported Claims", value: data.unsupported_claims },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Overview</h1>
        <p className="text-xs text-slate-500 mt-1">
          Live backend telemetry across ingestion, provenance, ML detection, and verification.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {cards.map((c) => (
          <div key={c.label} className="bg-white border border-slate-200 rounded-lg p-4">
            <div className="text-xs text-slate-500">{c.label}</div>
            <div className="text-2xl font-semibold text-slate-900 mt-1">{c.value}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-slate-900 mb-3">Field Provenance Distribution</h2>
          {data.provenance_distribution.length === 0 ? (
            <div className="text-xs text-slate-500 py-8 text-center">No provenance records yet. Ingest a dataset to populate.</div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.provenance_distribution}>
                  <XAxis dataKey="category" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#0f172a" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 mb-2">Recent AI Investigations</h2>
            {data.recent_investigations.length === 0 ? (
              <div className="text-xs text-slate-500">No investigations recorded yet.</div>
            ) : (
              <ul className="divide-y divide-slate-100 text-xs">
                {data.recent_investigations.map((inv) => (
                  <li key={inv.id} className="py-2 flex justify-between">
                    <span className="font-medium text-slate-800">{inv.title}</span>
                    <span className="text-slate-500">
                      {inv.confidence_tier} (ESR: {(inv.evidence_support_score * 100).toFixed(0)}%)
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-900 mb-2">Recent Experiment Runs</h2>
            {data.recent_experiment_runs.length === 0 ? (
              <div className="text-xs text-slate-500">No experiment runs recorded yet.</div>
            ) : (
              <ul className="divide-y divide-slate-100 text-xs">
                {data.recent_experiment_runs.map((r) => (
                  <li key={r.id} className="py-2 flex justify-between">
                    <span className="font-mono text-slate-700">{r.id.slice(0, 8)}</span>
                    <span className="text-slate-500">{r.status}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
