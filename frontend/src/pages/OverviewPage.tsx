import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../services/api";
import { EmptyState, ErrorState, LoadingState, MetricDisplay, PageHeader, StatusPill } from "../components/ui";

interface HealthStatus {
  status: string;
  service: string;
  version: string;
  database: string;
  llm_provider: string;
}

interface OverviewStats {
  total_events: number | null;
  processed_datasets: number | null;
  suspicious_events: number | null;
  injection_indicators: number | null;
  total_investigations: number | null;
  unsupported_claims: number | null;
  provenance_distribution: { category: string; count: number }[];
  recent_investigations: {
    id: string;
    title: string;
    confidence_tier: string;
    evidence_support_score: number | null;
    created_at: string;
  }[];
  recent_experiment_runs: {
    id: string;
    experiment_id: string;
    status: string;
    started_at: string | null;
  }[];
}

interface CompareResponse {
  comparison: {
    run_id: string;
    experiment_name: string;
    metric_schema_version: string;
    evaluation_mode: string;
    audit_status: string;
    started_at: string | null;
  }[];
}

interface DatasetsResponse {
  items: {
    id: string;
    name: string;
    source_format?: string;
    record_count?: number | null;
    status?: string;
  }[];
}

export function OverviewPage() {
  const {
    data: health,
    isError: healthError,
  } = useQuery({
    queryKey: ["backend-health"],
    queryFn: () => apiFetch<HealthStatus>("/health"),
    retry: 1,
  });

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["overview-stats"],
    queryFn: () => apiFetch<OverviewStats>("/overview/stats"),
  });

  const { data: compareData } = useQuery({
    queryKey: ["overview-experiments-v25"],
    queryFn: () => apiFetch<CompareResponse>("/experiments/compare?schema_version=v2.4&exclude_legacy=true&audit_version=v2.5"),
    retry: 1,
  });

  const { data: datasetsData } = useQuery({
    queryKey: ["overview-datasets"],
    queryFn: () => apiFetch<DatasetsResponse>("/datasets"),
    retry: 1,
  });

  const healthPill = healthError || !health ? (
    <StatusPill label="Backend: Unreachable" tone="critical" />
  ) : health.status === "healthy" ? (
    <StatusPill label={`Backend: Healthy (${health.database})`} tone="low" />
  ) : (
    <StatusPill label={`Backend: ${health.status}`} tone="high" />
  );

  const providerPill = health?.llm_provider ? (
    <StatusPill label={`LLM: ${health.llm_provider}`} tone={health.llm_provider === "offline" ? "neutral" : "accent"} />
  ) : null;

  if (isLoading) return <LoadingState message="Loading platform overview..." />;
  if (error || !data) {
    return (
      <div className="space-y-4">
        <PageHeader
          title="Overview"
          subtitle="Live backend telemetry across ingestion, provenance, ML detection, correlation and evidence verification."
          actions={
            <div className="flex items-center gap-2">
              {healthPill}
              {providerPill}
            </div>
          }
        />
        <ErrorState
          title="Failed to load overview metrics"
          message={error instanceof Error ? error.message : "Backend overview endpoint unavailable."}
          onRetry={() => void refetch()}
        />
      </div>
    );
  }

  const cards = [
    { label: "Total Ingested Events", value: data.total_events },
    { label: "Processed Datasets", value: data.processed_datasets },
    { label: "Suspicious Events (ML)", value: data.suspicious_events },
    { label: "Injection Indicators", value: data.injection_indicators },
    { label: "AI Investigations", value: data.total_investigations },
    { label: "Unsupported Claims", value: data.unsupported_claims },
  ];

  const recentComparedRuns = (compareData?.comparison || []).slice(0, 5);
  const datasets = (datasetsData?.items || []).slice(0, 5);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Overview"
        subtitle="Live backend telemetry across ingestion, provenance, ML detection, correlation and evidence verification."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {healthPill}
            {providerPill}
          </div>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        {cards.map((c) => (
          <MetricDisplay key={c.label} label={c.label} value={c.value} />
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Field Provenance Distribution */}
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">Field Provenance Distribution</h2>
            <Link to="/provenance" className="text-[11px] text-[var(--sx-accent)] hover:underline inline-flex items-center gap-1">
              <span>Inspect Provenance</span>
              <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
          {data.provenance_distribution.length === 0 ? (
            <EmptyState
              title="No provenance records yet"
              description="Ingest a dataset to populate field-level provenance categories."
            />
          ) : (
            <div className="h-64 w-full min-w-0">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.provenance_distribution} margin={{ top: 8, right: 8, left: -12, bottom: 8 }}>
                  <XAxis
                    dataKey="category"
                    tick={{ fontSize: 10, fill: "var(--sx-muted)" }}
                    axisLine={{ stroke: "var(--sx-border-subtle)" }}
                    tickLine={{ stroke: "var(--sx-border-subtle)" }}
                  />
                  <YAxis
                    tick={{ fontSize: 11, fill: "var(--sx-muted)" }}
                    axisLine={{ stroke: "var(--sx-border-subtle)" }}
                    tickLine={{ stroke: "var(--sx-border-subtle)" }}
                  />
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
          )}
        </div>

        {/* Recent AI Investigations */}
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">Recent AI Investigations</h2>
            <Link to="/investigations" className="text-[11px] text-[var(--sx-accent)] hover:underline inline-flex items-center gap-1">
              <span>Open Investigations</span>
              <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
          {data.recent_investigations.length === 0 ? (
            <EmptyState
              title="No investigations recorded yet"
              description="Run an AI investigation from the Investigations workspace to populate verified findings."
            />
          ) : (
            <ul className="divide-y divide-[var(--sx-border-subtle)] text-xs">
              {data.recent_investigations.map((inv) => (
                <li key={inv.id} className="py-2.5">
                  <Link
                    to="/investigations"
                    className="flex flex-wrap items-center justify-between gap-2 hover:text-[var(--sx-accent)] transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-[var(--sx-text)] truncate">{inv.title}</div>
                      <div className="text-[10px] font-mono-tech text-[var(--sx-muted)]">
                        {inv.id.slice(0, 8)} &bull; {new Date(inv.created_at).toLocaleString()}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0 tabular-nums">
                      <StatusPill label={inv.confidence_tier} tone="accent" />
                      <span className="text-[11px] text-[var(--sx-muted)]">
                        ESR: {inv.evidence_support_score === null ? "N/A" : `${(inv.evidence_support_score * 100).toFixed(0)}%`}
                      </span>
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Recent Experiment Runs */}
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">Recent Experiment Runs</h2>
            <Link to="/research" className="text-[11px] text-[var(--sx-accent)] hover:underline inline-flex items-center gap-1">
              <span>Research Lab</span>
              <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
          {recentComparedRuns.length > 0 ? (
            <ul className="divide-y divide-[var(--sx-border-subtle)] text-xs">
              {recentComparedRuns.map((r) => (
                <li key={r.run_id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-[var(--sx-text)] truncate">{r.experiment_name || r.run_id.slice(0, 8)}</div>
                    <div className="text-[10px] font-mono-tech text-[var(--sx-muted)]">
                      {r.run_id.slice(0, 8)} &bull; {r.metric_schema_version} &bull; {r.evaluation_mode}
                    </div>
                  </div>
                  <StatusPill
                    label={`v2.5: ${r.audit_status}`}
                    tone={r.audit_status === "verified" ? "low" : r.audit_status === "mismatch" ? "high" : "neutral"}
                  />
                </li>
              ))}
            </ul>
          ) : data.recent_experiment_runs.length === 0 ? (
            <div className="text-xs text-[var(--sx-muted)] py-4">No experiment runs recorded yet.</div>
          ) : (
            <ul className="divide-y divide-[var(--sx-border-subtle)] text-xs">
              {data.recent_experiment_runs.map((r) => (
                <li key={r.id} className="py-2 flex items-center justify-between gap-2">
                  <span className="font-mono-tech text-[var(--sx-text)]">{r.id.slice(0, 8)}</span>
                  <StatusPill label={r.status} tone={r.status === "completed" ? "low" : "neutral"} />
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Dataset Processing Status */}
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">Registered Datasets</h2>
            <Link to="/ingestion" className="text-[11px] text-[var(--sx-accent)] hover:underline inline-flex items-center gap-1">
              <span>Data Ingestion</span>
              <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
          {datasets.length === 0 ? (
            <div className="text-xs text-[var(--sx-muted)] py-4">No datasets registered yet.</div>
          ) : (
            <ul className="divide-y divide-[var(--sx-border-subtle)] text-xs">
              {datasets.map((ds) => (
                <li key={ds.id} className="py-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-[var(--sx-text)] truncate">{ds.name}</div>
                    <div className="text-[10px] font-mono-tech text-[var(--sx-muted)]">
                      {ds.id.slice(0, 8)} &bull; {ds.source_format || "dataset"}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0 tabular-nums">
                    <span className="text-[11px] text-[var(--sx-muted)]">
                      {ds.record_count === null || ds.record_count === undefined ? "N/A" : `${ds.record_count} rows`}
                    </span>
                    {ds.status && <StatusPill label={ds.status} tone="neutral" />}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
