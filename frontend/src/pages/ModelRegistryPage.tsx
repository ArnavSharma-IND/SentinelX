import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Check, Copy } from "lucide-react";
import { apiFetch } from "../services/api";
import {
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricDisplay,
  PageHeader,
  StatusPill,
} from "../components/ui";

function CopyModelId({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        void navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1400);
      }}
      title={`Copy: ${value}`}
      className="inline-flex items-center gap-1 font-mono-tech text-[11px] text-[var(--sx-muted)] hover:text-[var(--sx-text)]"
    >
      <span>{value.slice(0, 8)}</span>
      {copied ? <Check className="w-3 h-3 text-[var(--sx-low)]" /> : <Copy className="w-3 h-3" />}
    </button>
  );
}

const SCHEMA_DESCRIPTIONS: Record<string, string> = {
  "v1.1": "SentinelX native Channel A telemetry schema (excludes Channel B untrusted text fields).",
  "v1.0": "Legacy SentinelX Channel A feature schema (initial baseline).",
  "v1.2-unsw": "Legacy 6-feature UNSW-NB15 adapter (superseded by v1.3-unsw due to service/ordinal limitations).",
  "v1.3-unsw": "Corrected 152-feature UNSW-NB15 adapter (ohe-v1.0 + standard scaling fit strictly on 149,039 train split).",
};

export function ModelRegistryPage() {
  const [search, setSearch] = useState("");
  const [algoFilter, setAlgoFilter] = useState("");
  const [schemaFilter, setSchemaFilter] = useState("");
  const [versionFilter, setVersionFilter] = useState("");
  const [activeFilter, setActiveFilter] = useState("");
  const [selectedModel, setSelectedModel] = useState<any | null>(null);

  const {
    data: modelsData,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ["detection-models"],
    queryFn: () => apiFetch<{ items: any[] }>("/detection/models"),
  });

  const { data: datasetsData } = useQuery({
    queryKey: ["datasets"],
    queryFn: () => apiFetch<{ items: any[] }>("/datasets"),
  });

  const { data: adaptersData } = useQuery({
    queryKey: ["adapters"],
    queryFn: () => apiFetch<{ adapters: any[] }>("/datasets/adapters"),
  });

  const datasetsById = useMemo(() => {
    const m: Record<string, any> = {};
    for (const d of datasetsData?.items || []) m[d.id] = d;
    return m;
  }, [datasetsData]);

  const items = modelsData?.items || [];
  const algorithms = useMemo(() => Array.from(new Set(items.map((m) => m.model_type).filter(Boolean))).sort(), [items]);
  const schemas = useMemo(() => Array.from(new Set(items.map((m) => m.feature_schema_version).filter(Boolean))).sort(), [items]);
  const versions = useMemo(() => Array.from(new Set(items.map((m) => m.version_tag).filter(Boolean))).sort(), [items]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((m) => {
      if (algoFilter && m.model_type !== algoFilter) return false;
      if (schemaFilter && m.feature_schema_version !== schemaFilter) return false;
      if (versionFilter && m.version_tag !== versionFilter) return false;
      if (activeFilter === "active" && !m.is_active) return false;
      if (activeFilter === "inactive" && m.is_active) return false;
      if (!q) return true;
      return (
        (m.model_name || "").toLowerCase().includes(q) ||
        (m.model_type || "").toLowerCase().includes(q) ||
        (m.id || "").toLowerCase().includes(q) ||
        (m.version_tag || "").toLowerCase().includes(q)
      );
    });
  }, [items, search, algoFilter, schemaFilter, versionFilter, activeFilter]);

  const uniqueRegisteredIds = new Set(items.map((m) => m.model_id).filter(Boolean));
  const activeCount = items.filter((m) => m.is_active).length;
  const evaluatedCount = items.filter((m) => m.metrics && Object.keys(m.metrics).length > 0).length;

  const clearFilters = () => {
    setSearch("");
    setAlgoFilter("");
    setSchemaFilter("");
    setVersionFilter("");
    setActiveFilter("");
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Model Registry"
        subtitle="Discover and inspect registered SentinelX machine-learning model versions, feature schemas, hyperparameters, and training records."
        actions={
          <Link
            to="/detection"
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-[var(--sx-border)] text-xs text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)]"
          >
            <span>Open Threat Detection</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
        }
      />

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        <MetricDisplay
          label="Registered Parent Models"
          value={modelsData ? (uniqueRegisteredIds.size > 0 ? uniqueRegisteredIds.size : "N/A") : "N/A"}
          sublabel="Distinct model_id entries"
        />
        <MetricDisplay label="Trained Model Versions" value={modelsData ? items.length : "N/A"} />
        <MetricDisplay label="Active Versions" value={modelsData ? activeCount : "N/A"} />
        <MetricDisplay
          label="With Recorded Metrics"
          value={modelsData ? evaluatedCount : "N/A"}
          sublabel="Evaluated != validated for prod"
        />
      </div>

      {/* Discovery & Filtering */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3 text-xs">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search name, ID, algorithm..."
            className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          />
          <select
            value={algoFilter}
            onChange={(e) => setAlgoFilter(e.target.value)}
            aria-label="Filter by algorithm"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Algorithms</option>
            {algorithms.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
          <select
            value={schemaFilter}
            onChange={(e) => setSchemaFilter(e.target.value)}
            aria-label="Filter by feature schema"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Feature Schemas</option>
            {schemas.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            value={versionFilter}
            onChange={(e) => setVersionFilter(e.target.value)}
            aria-label="Filter by version"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Versions</option>
            {versions.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
          <select
            value={activeFilter}
            onChange={(e) => setActiveFilter(e.target.value)}
            aria-label="Filter by availability"
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
          >
            <option value="">All Statuses</option>
            <option value="active">Active</option>
            <option value="inactive">Inactive</option>
          </select>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--sx-muted)]">
          <span>
            Showing {filtered.length} of {items.length} retrieved model versions (client-side filter)
          </span>
          <button type="button" onClick={clearFilters} className="underline hover:text-[var(--sx-text)]">
            Clear Filters
          </button>
        </div>
      </div>

      {isLoading ? (
        <LoadingState message="Loading model registry..." />
      ) : error ? (
        <ErrorState
          title="Failed to load models"
          message={error instanceof Error ? error.message : "Model registry API unavailable"}
          onRetry={() => void refetch()}
        />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No matching model versions"
          description="Clear filters or train a Channel A model in Threat Detection."
        />
      ) : (
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                <th className="px-3.5 py-2.5">Model / ID</th>
                <th className="px-3.5 py-2.5">Algorithm</th>
                <th className="px-3.5 py-2.5">Feature Schema</th>
                <th className="px-3.5 py-2.5">Version</th>
                <th className="px-3.5 py-2.5">Training Dataset</th>
                <th className="px-3.5 py-2.5">Seed</th>
                <th className="px-3.5 py-2.5">Trained At</th>
                <th className="px-3.5 py-2.5">Status</th>
                <th className="px-3.5 py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((m) => {
                const dsName = m.training_dataset_id
                  ? datasetsById[m.training_dataset_id]?.name || m.training_dataset_id.slice(0, 8)
                  : "N/A";
                return (
                  <tr
                    key={m.id}
                    onClick={() => setSelectedModel(m)}
                    className="border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)]"
                  >
                    <td className="px-3.5 py-2.5">
                      <div className="font-medium text-[var(--sx-text)]">
                        {m.model_name && m.model_name !== "unknown" ? m.model_name : m.model_type}
                      </div>
                      <CopyModelId value={m.id} />
                    </td>
                    <td className="px-3.5 py-2.5 font-mono-tech">{m.model_type || "unknown"}</td>
                    <td className="px-3.5 py-2.5">
                      <StatusPill label={m.feature_schema_version || "N/A"} tone="accent" />
                    </td>
                    <td className="px-3.5 py-2.5 font-mono-tech">{m.version_tag}</td>
                    <td className="px-3.5 py-2.5 font-mono-tech text-[11px] text-[var(--sx-muted)]">{dsName}</td>
                    <td className="px-3.5 py-2.5 tabular-nums font-mono-tech">{m.random_seed ?? "N/A"}</td>
                    <td className="px-3.5 py-2.5 text-[11px] text-[var(--sx-muted)] whitespace-nowrap">
                      {new Date(m.created_at).toLocaleString()}
                    </td>
                    <td className="px-3.5 py-2.5">
                      <StatusPill label={m.is_active ? "Active" : "Inactive"} tone={m.is_active ? "low" : "neutral"} />
                    </td>
                    <td className="px-3.5 py-2.5 whitespace-nowrap" onClick={(ev) => ev.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => setSelectedModel(m)}
                        className="text-[var(--sx-accent)] hover:underline font-medium"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Feature Schema Reference */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2.5 text-xs">
        <div className="font-editorial text-sm text-[var(--sx-text)]">Feature Schema &amp; Adapter Distinction</div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {Object.entries(SCHEMA_DESCRIPTIONS).map(([ver, desc]) => (
            <div key={ver} className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <div className="font-mono-tech text-[11px] text-[var(--sx-accent)]">{ver}</div>
              <div className="mt-1 text-[var(--sx-muted)]">{desc}</div>
            </div>
          ))}
        </div>
        {adaptersData?.adapters && (
          <div className="text-[11px] text-[var(--sx-muted)] pt-1">
            Registered benchmark adapters: {adaptersData.adapters.map((a) => a.name).join(", ")}.
          </div>
        )}
      </div>

      {/* Model Details Drawer */}
      <Drawer open={Boolean(selectedModel)} onClose={() => setSelectedModel(null)} title="Model Version Inspection">
        {selectedModel && (
          <div className="space-y-5 text-xs">
            <div className="space-y-1.5">
              <div className="font-editorial text-base text-[var(--sx-text)]">
                {selectedModel.model_name && selectedModel.model_name !== "unknown"
                  ? selectedModel.model_name
                  : selectedModel.model_type}{" "}
                ({selectedModel.version_tag})
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <CopyModelId value={selectedModel.id} />
                <StatusPill label={selectedModel.feature_schema_version} tone="accent" />
                <StatusPill label={selectedModel.is_active ? "Active" : "Inactive"} tone={selectedModel.is_active ? "low" : "neutral"} />
              </div>
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1.5">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Training Metadata &amp; Hyperparameters</div>
              <div className="text-[var(--sx-text)]">
                Dataset:{" "}
                <span className="font-mono-tech">
                  {selectedModel.training_dataset_id
                    ? datasetsById[selectedModel.training_dataset_id]?.name || selectedModel.training_dataset_id
                    : "N/A"}
                </span>
              </div>
              <div className="text-[var(--sx-muted)]">Random Seed: {selectedModel.random_seed ?? "N/A"}</div>
              <pre className="font-mono-tech text-[11px] overflow-x-auto pt-1">
                {JSON.stringify(selectedModel.hyperparameters || {}, null, 2)}
              </pre>
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Feature Schema Inspector</div>
              <div className="font-mono-tech text-[11px] text-[var(--sx-accent)]">{selectedModel.feature_schema_version}</div>
              <p className="text-[var(--sx-muted)]">
                {SCHEMA_DESCRIPTIONS[selectedModel.feature_schema_version] ||
                  "Custom feature schema version. Channel B untrusted text is excluded from Channel A ML vectors."}
              </p>
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Artifact Information</div>
              <p className="text-[var(--sx-muted)]">
                Artifact path, file size, and SHA-256 digest are not exposed by <span className="font-mono-tech">GET /api/v1/detection/models</span>.
                Active status: <span className="font-mono-tech text-[var(--sx-text)]">{String(selectedModel.is_active)}</span>.
              </p>
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Recorded Metrics</div>
              {selectedModel.metrics && Object.keys(selectedModel.metrics).length > 0 ? (
                <pre className="font-mono-tech text-[11px] overflow-x-auto">
                  {JSON.stringify(selectedModel.metrics, null, 2)}
                </pre>
              ) : (
                <div className="text-[var(--sx-muted)]">
                  N/A — No evaluation metrics stored on this model version record.
                </div>
              )}
            </div>

            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)]">Pipeline Compatibility</div>
              <div className="text-[var(--sx-text)]">
                {selectedModel.feature_schema_version === "v1.0" || selectedModel.feature_schema_version === "v1.1"
                  ? "Compatible with SentinelX native Channel A detection pipeline."
                  : selectedModel.feature_schema_version === "v1.2-unsw" || selectedModel.feature_schema_version === "v1.3-unsw"
                    ? "UNSW-NB15 adapter schema (not interchangeable with SentinelX v1.1)."
                    : "Unknown / unverified feature schema compatibility."}
              </div>
            </div>

            <div className="pt-2 border-t border-[var(--sx-border-subtle)] flex items-center justify-between gap-2">
              {selectedModel.is_active ? (
                <Link
                  to={`/detection?model_id=${encodeURIComponent(selectedModel.id)}&dataset_id=${encodeURIComponent(
                    selectedModel.training_dataset_id || ""
                  )}`}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[var(--sx-accent)] text-white font-medium"
                >
                  <span>Open in Threat Detection</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </Link>
              ) : (
                <span className="text-[11px] text-[var(--sx-muted)]">Inactive model version (cannot launch directly)</span>
              )}
              <span className="text-[11px] text-[var(--sx-muted)]">Model deletion/promotion not exposed</span>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
