import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";
import { EmptyState, ErrorState, LoadingState, MetricDisplay, PageHeader, SeverityIndicator, StatusPill } from "../components/ui";

export function ThreatDetectionPage() {
  const qc = useQueryClient();
  const [searchParams] = useSearchParams();
  const requestedModelId = searchParams.get("model_id") || "";
  const requestedDatasetId = searchParams.get("dataset_id") || "";
  const [datasetId, setDatasetId] = useState(() => requestedDatasetId);
  const [modelType, setModelType] = useState("isolation_forest");
  const [filterVersionId, setFilterVersionId] = useState(() => requestedModelId);
  const [latestOnly, setLatestOnly] = useState(true);
  const [diagnostics, setDiagnostics] = useState<any>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: models } = useQuery({ queryKey: ["detection-models"], queryFn: () => apiFetch<{ items: any[] }>("/detection/models") });
  const datasetList = datasets?.items || [];
  const modelList = models?.items || [];
  const invalidDatasetParam = Boolean(datasetId && datasets && !datasetList.some((d) => d.id === datasetId));
  const invalidModelParam = Boolean(filterVersionId && models && !modelList.some((m) => m.id === filterVersionId));
  const activeDs = invalidDatasetParam ? "" : datasetId || datasetList[0]?.id || "";

  const { data: results, isLoading: resLoading, error: resError, refetch } = useQuery({
    queryKey: ["detection-results", activeDs, filterVersionId, latestOnly],
    queryFn: () => {
      const params = new URLSearchParams();
      if (activeDs) params.set("dataset_id", activeDs);
      if (filterVersionId) params.set("model_version_id", filterVersionId);
      params.set("latest_only", String(latestOnly));
      return apiFetch<{ items: any[] }>(`/detection/results?${params.toString()}`);
    },
  });

  const runTrainAndDetect = async () => {
    if (!activeDs) return;
    setErrorMsg(null);
    setRunning(true);
    setMsg("Training Channel A ML model...");
    try {
      const tr = await apiFetch<{
        model_version_id: string;
        version_tag: string;
        model_type: string;
        feature_diagnostics?: any;
      }>("/detection/train", {
        method: "POST",
        body: JSON.stringify({ dataset_id: activeDs, model_type: modelType }),
      });
      setMsg(`Model ${tr.model_type} (${tr.version_tag}) trained. Running inference...`);
      const det = await apiFetch<{
        evaluated: number;
        anomalous_count: number;
        model_type: string;
        mode: string;
        feature_diagnostics?: any;
      }>("/detection/run", {
        method: "POST",
        body: JSON.stringify({ dataset_id: activeDs, model_version_id: tr.model_version_id }),
      });
      setDiagnostics(det.feature_diagnostics || tr.feature_diagnostics || null);
      setFilterVersionId(tr.model_version_id);
      setMsg(
        `Evaluated ${det.evaluated} events using ${det.model_type} (${det.mode}); ${det.anomalous_count} flagged anomalous.`
      );
      void qc.invalidateQueries({ queryKey: ["detection-results"] });
      void qc.invalidateQueries({ queryKey: ["detection-models"] });
    } catch (err) {
      setMsg(null);
      setErrorMsg(err instanceof Error ? err.message : "Detection failed");
    } finally {
      setRunning(false);
    }
  };

  const runExistingModel = async () => {
    if (!activeDs || !filterVersionId || invalidModelParam) return;
    setErrorMsg(null);
    setRunning(true);
    setMsg("Running inference with selected registered model...");
    try {
      const det = await apiFetch<{
        evaluated: number;
        anomalous_count: number;
        model_type: string;
        mode: string;
        feature_diagnostics?: any;
      }>("/detection/run", {
        method: "POST",
        body: JSON.stringify({ dataset_id: activeDs, model_version_id: filterVersionId }),
      });
      setDiagnostics(det.feature_diagnostics || null);
      setMsg(
        `Evaluated ${det.evaluated} events using ${det.model_type} (${det.mode}); ${det.anomalous_count} flagged anomalous.`
      );
      void qc.invalidateQueries({ queryKey: ["detection-results"] });
    } catch (err) {
      setMsg(null);
      setErrorMsg(err instanceof Error ? err.message : "Detection run failed");
    } finally {
      setRunning(false);
    }
  };

  const rows = results?.items || [];
  const anomalousCount = rows.filter((r) => r.is_anomalous).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Detection"
        subtitle="Channel A ML detection (Isolation Forest, One-Class SVM, Random Forest). Anomaly scores are statistical indicators, not proof of attack."
      />

      <div className="grid grid-cols-1 sm:grid-cols-4 gap-3.5">
        <MetricDisplay label="Displayed Results" value={rows.length} />
        <MetricDisplay label="Flagged Anomalous" value={anomalousCount} />
        <MetricDisplay label="Trained Model Versions" value={models?.items?.length ?? "N/A"} sublabel="From /detection/models" />
        <MetricDisplay label="Calibrated Prob." value="N/A" sublabel="Anomaly scores != probabilities" />
      </div>

      <div className="flex flex-wrap gap-3 items-center text-xs">
        <select
          value={activeDs}
          onChange={(e) => {
            setDatasetId(e.target.value);
            setFilterVersionId("");
          }}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
        >
          {(datasets?.items || []).map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>
        <select
          value={modelType}
          onChange={(e) => setModelType(e.target.value)}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
        >
          <option value="isolation_forest">Isolation Forest</option>
          <option value="one_class_svm">One-Class SVM</option>
          <option value="random_forest">Random Forest (Supervised)</option>
        </select>
        <button
          type="button"
          disabled={running || !activeDs}
          onClick={() => void runTrainAndDetect()}
          className="px-4 py-1.5 bg-[var(--sx-accent)] text-white rounded font-medium disabled:opacity-50"
        >
          {running ? "Running..." : "Train & Run Detection"}
        </button>
        {filterVersionId && !invalidModelParam && (
          <button
            type="button"
            disabled={running || !activeDs}
            onClick={() => void runExistingModel()}
            className="px-3.5 py-1.5 border border-[var(--sx-border)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] font-medium disabled:opacity-50"
          >
            Run Selected Model
          </button>
        )}
        <select
          value={filterVersionId}
          onChange={(e) => setFilterVersionId(e.target.value)}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
        >
          <option value="">Auto (Latest / All)</option>
          {(models?.items || []).map((m) => (
            <option key={m.id} value={m.id}>
              {m.model_type} ({m.version_tag})
            </option>
          ))}
        </select>
        <label className="flex items-center gap-1.5 text-[var(--sx-text)]">
          <input type="checkbox" checked={latestOnly} onChange={(e) => setLatestOnly(e.target.checked)} />
          Latest run only
        </label>
      </div>

      {(invalidDatasetParam || invalidModelParam) && (
        <ErrorState
          title="Invalid query parameter"
          message={`${invalidModelParam ? `Model version '${filterVersionId}' not found in registry. ` : ""}${invalidDatasetParam ? `Dataset '${datasetId}' not found.` : ""}`}
        />
      )}

      {msg && (
        <div className="text-xs text-[var(--sx-text)] bg-[var(--sx-accent-soft)] border border-[var(--sx-accent)] p-2.5 rounded">
          {msg}
        </div>
      )}
      {errorMsg && <ErrorState title="Detection Error" message={errorMsg} />}

      {diagnostics && (
        <div className="text-xs rounded-md bg-[var(--sx-surface)] border border-[var(--sx-border-subtle)] p-3.5 space-y-1">
          <div className="font-medium text-[var(--sx-text)]">
            Channel A Feature Diagnostics: {diagnostics.unique_vector_count} unique vectors / {diagnostics.sample_count} events
            {diagnostics.identical_feature_vectors ? " (WARNING: Identical feature vectors)" : ""}
          </div>
          <div className="text-[var(--sx-muted)] font-mono-tech text-[11px]">
            Active columns ({diagnostics.active_columns?.length || 0}): {(diagnostics.active_columns || []).join(", ") || "none"}
          </div>
          <div className="text-[var(--sx-muted)] font-mono-tech text-[11px]">
            Zero-variance columns ({diagnostics.zero_variance_columns?.length || 0}):{" "}
            {(diagnostics.zero_variance_columns || []).join(", ") || "none"}
          </div>
        </div>
      )}

      {resLoading ? (
        <LoadingState message="Loading detection results..." />
      ) : resError ? (
        <ErrorState
          title="Failed to load detection results"
          message={resError instanceof Error ? resError.message : "Detection results API unavailable"}
          onRetry={() => void refetch()}
        />
      ) : rows.length === 0 ? (
        <EmptyState
          title="No detection results"
          description="Select a dataset and click Train & Run Detection to score Channel A telemetry."
        />
      ) : (
        <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                <th className="px-3.5 py-2.5">Event ID</th>
                <th className="px-3.5 py-2.5">Model Type</th>
                <th className="px-3.5 py-2.5">Version</th>
                <th className="px-3.5 py-2.5">Anomaly Score</th>
                <th className="px-3.5 py-2.5">Flagged</th>
                <th className="px-3.5 py-2.5">Risk Level</th>
                <th className="px-3.5 py-2.5">Executed At</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-b border-[var(--sx-border-subtle)] last:border-b-0">
                  <td className="px-3.5 py-2.5 font-mono-tech text-[11px]">{r.event_id.slice(0, 12)}</td>
                  <td className="px-3.5 py-2.5">{r.model_type}</td>
                  <td className="px-3.5 py-2.5 font-mono-tech text-[11px]">{r.version_tag}</td>
                  <td className="px-3.5 py-2.5 tabular-nums font-mono-tech">{r.anomaly_score}</td>
                  <td className="px-3.5 py-2.5">
                    <StatusPill label={r.is_anomalous ? "Anomalous" : "Normal"} tone={r.is_anomalous ? "high" : "low"} />
                  </td>
                  <td className="px-3.5 py-2.5">
                    <SeverityIndicator severity={r.risk_level} />
                  </td>
                  <td className="px-3.5 py-2.5 text-[var(--sx-muted)]">{new Date(r.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function CorrelationPage() {
  const qc = useQueryClient();
  const [datasetId, setDatasetId] = useState("");
  const [windowSec, setWindowSec] = useState(300);
  const [activeGraph, setActiveGraph] = useState<any>(null);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: graphs, isLoading: graphsLoading } = useQuery({
    queryKey: ["correlation-graphs"],
    queryFn: () => apiFetch<{ items: any[] }>("/correlation"),
  });
  const activeDs = datasetId || datasets?.items?.[0]?.id || "";

  const runCorrelation = async () => {
    if (!activeDs) return;
    setErrorMsg(null);
    setRunning(true);
    try {
      const g = await apiFetch<any>("/correlation/run", {
        method: "POST",
        body: JSON.stringify({ dataset_id: activeDs, time_window_seconds: windowSec }),
      });
      setActiveGraph(g);
      setSelectedNode(null);
      void qc.invalidateQueries({ queryKey: ["correlation-graphs"] });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Correlation failed");
    } finally {
      setRunning(false);
    }
  };

  const loadGraph = async (graphId: string) => {
    setErrorMsg(null);
    try {
      const g = await apiFetch<any>(`/correlation/${graphId}`);
      setActiveGraph(g);
      setSelectedNode(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load correlation graph");
    }
  };

  const nodes: any[] = activeGraph?.nodes || [];
  const edges: any[] = activeGraph?.edges || [];
  const visibleNodes = nodes.slice(0, 18);

  const nodePositions = new Map<string, { x: number; y: number }>();
  visibleNodes.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, visibleNodes.length);
    nodePositions.set(n.id, {
      x: 220 + 145 * Math.cos(angle),
      y: 150 + 105 * Math.sin(angle),
    });
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Event Correlation"
        subtitle="NetworkX temporal, shared-IP, session, and cross-event correlation (correlation indicates relationship, not proof of causation)."
      />

      <div className="flex flex-wrap gap-3 items-center text-xs">
        <select
          value={activeDs}
          onChange={(e) => setDatasetId(e.target.value)}
          className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
        >
          {(datasets?.items || []).map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-1.5 text-[var(--sx-muted)]">
          Window (s):
          <input
            type="number"
            min={1}
            value={windowSec}
            onChange={(e) => setWindowSec(Number(e.target.value))}
            className="px-2.5 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] w-24"
          />
        </label>
        <button
          type="button"
          disabled={running || !activeDs}
          onClick={() => void runCorrelation()}
          className="px-4 py-1.5 bg-[var(--sx-accent)] text-white rounded font-medium disabled:opacity-50"
        >
          {running ? "Building..." : "Build Correlation Graph"}
        </button>
      </div>

      {errorMsg && <ErrorState title="Correlation Error" message={errorMsg} />}

      {activeGraph && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
          <div className="lg:col-span-2 rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-medium text-[var(--sx-text)]">
                Nodes: {activeGraph.node_count} | Edges: {activeGraph.edge_count}
              </div>
              <StatusPill label="Non-Causal Relationship Graph" tone="neutral" />
            </div>
            {activeGraph.summary?.causal_disclaimer && (
              <div className="text-[11px] text-[var(--sx-muted)]">{activeGraph.summary.causal_disclaimer}</div>
            )}

            {visibleNodes.length === 0 ? (
              <EmptyState title="Empty graph" description="No correlated nodes found for the selected dataset/window." />
            ) : (
              <svg viewBox="0 0 440 300" className="w-full h-72 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)]">
                {edges.slice(0, 60).map((ed, idx) => {
                  const p1 = nodePositions.get(ed.source);
                  const p2 = nodePositions.get(ed.target);
                  if (!p1 || !p2) return null;
                  return (
                    <line
                      key={idx}
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke="var(--sx-border)"
                      strokeWidth="1.2"
                    />
                  );
                })}
                {visibleNodes.map((n) => {
                  const pos = nodePositions.get(n.id)!;
                  const isSel = selectedNode?.id === n.id;
                  return (
                    <g
                      key={n.id}
                      onClick={() => setSelectedNode(n)}
                      className="cursor-pointer"
                    >
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={isSel ? 11 : 8}
                        fill={isSel ? "var(--sx-accent)" : "var(--sx-surface)"}
                        stroke="var(--sx-accent)"
                        strokeWidth="1.75"
                      />
                      <text
                        x={pos.x}
                        y={pos.y + 18}
                        textAnchor="middle"
                        fontSize="8"
                        fill="var(--sx-muted)"
                      >
                        {(n.label || n.id).slice(0, 10)}
                      </text>
                    </g>
                  );
                })}
              </svg>
            )}
          </div>

          <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2.5">
            <h2 className="font-editorial text-sm text-[var(--sx-text)]">Node / Edge Inspector</h2>
            {selectedNode ? (
              <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto max-h-64">
                {JSON.stringify(selectedNode, null, 2)}
              </pre>
            ) : (
              <div className="text-[var(--sx-muted)]">Click a graph node to inspect its event metadata.</div>
            )}
            <div className="text-[10px] uppercase tracking-wider text-[var(--sx-muted)] pt-2">Sample Edges</div>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] max-h-40 overflow-auto">
              {JSON.stringify(edges.slice(0, 12), null, 2)}
            </pre>
          </div>
        </div>
      )}

      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 text-xs">
        <h2 className="font-editorial text-sm text-[var(--sx-text)] mb-2">Saved Correlation Graphs</h2>
        {graphsLoading ? (
          <LoadingState message="Loading saved graphs..." />
        ) : !graphs?.items?.length ? (
          <EmptyState title="No correlation graphs yet" description="Build a correlation graph above to inspect relationships." />
        ) : (
          <ul className="divide-y divide-[var(--sx-border-subtle)]">
            {graphs.items.map((g) => (
              <li key={g.id} className="py-2 flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => void loadGraph(g.id)}
                  className="text-left font-medium text-[var(--sx-accent)] hover:underline"
                >
                  {g.name}
                </button>
                <span className="text-[var(--sx-muted)] tabular-nums">
                  {g.node_count} nodes / {g.edge_count} edges
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
