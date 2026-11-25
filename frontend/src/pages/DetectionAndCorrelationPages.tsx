import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

export function ThreatDetectionPage() {
  const qc = useQueryClient();
  const [datasetId, setDatasetId] = useState("");
  const [modelType, setModelType] = useState("isolation_forest");
  const [msg, setMsg] = useState<string | null>(null);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: results } = useQuery({ queryKey: ["detection-results"], queryFn: () => apiFetch<{ items: any[] }>("/detection/results") });

  const activeDs = datasetId || datasets?.items?.[0]?.id || "";

  const runTrainAndDetect = async () => {
    if (!activeDs) return;
    setMsg("Training Channel A ML model...");
    const tr = await apiFetch<{ model_version_id: string; version_tag: string }>("/detection/train", {
      method: "POST",
      body: JSON.stringify({ dataset_id: activeDs, model_type: modelType }),
    });
    setMsg(`Model ${tr.version_tag} trained. Running inference...`);
    const det = await apiFetch<{ evaluated: number; anomalous_count: number }>("/detection/run", {
      method: "POST",
      body: JSON.stringify({ dataset_id: activeDs, model_version_id: tr.model_version_id }),
    });
    setMsg(`Evaluated ${det.evaluated} events; ${det.anomalous_count} flagged anomalous.`);
    void qc.invalidateQueries({ queryKey: ["detection-results"] });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Threat Detection</h1>
        <p className="text-xs text-slate-500 mt-1">
          Channel A anomaly detection (Isolation Forest, One-Class SVM, Random Forest).
        </p>
      </div>

      <div className="flex flex-wrap gap-3 items-center text-xs">
        <select value={activeDs} onChange={(e) => setDatasetId(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
          {(datasets?.items || []).map((d) => (
            <option key={d.id} value={d.id}>{d.name}</option>
          ))}
        </select>
        <select value={modelType} onChange={(e) => setModelType(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
          <option value="isolation_forest">Isolation Forest</option>
          <option value="one_class_svm">One-Class SVM</option>
          <option value="random_forest">Random Forest</option>
        </select>
        <button onClick={() => void runTrainAndDetect()} className="px-4 py-1.5 bg-slate-900 text-white rounded font-medium">
          Train & Run Detection
        </button>
        {msg && <span className="text-slate-600">{msg}</span>}
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Event ID</th>
              <th>Anomaly Score</th>
              <th>Anomalous</th>
              <th>Risk Level</th>
            </tr>
          </thead>
          <tbody>
            {(results?.items || []).map((r) => (
              <tr key={r.id} className="border-b border-slate-100">
                <td className="py-2 font-mono">{r.event_id.slice(0, 12)}</td>
                <td>{r.anomaly_score}</td>
                <td>{r.is_anomalous ? "Yes" : "No"}</td>
                <td>{r.risk_level}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function CorrelationPage() {
  const qc = useQueryClient();
  const [datasetId, setDatasetId] = useState("");
  const [windowSec, setWindowSec] = useState(300);
  const [activeGraph, setActiveGraph] = useState<any>(null);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: graphs } = useQuery({ queryKey: ["correlation-graphs"], queryFn: () => apiFetch<{ items: any[] }>("/correlation") });
  const activeDs = datasetId || datasets?.items?.[0]?.id || "";

  const runCorrelation = async () => {
    if (!activeDs) return;
    const g = await apiFetch<any>("/correlation/run", {
      method: "POST",
      body: JSON.stringify({ dataset_id: activeDs, time_window_seconds: windowSec }),
    });
    setActiveGraph(g);
    void qc.invalidateQueries({ queryKey: ["correlation-graphs"] });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Event Correlation</h1>
        <p className="text-xs text-slate-500 mt-1">
          NetworkX temporal, shared-IP, session, and cross-event injection correlation (correlation != causation).
        </p>
      </div>

      <div className="flex gap-3 items-center text-xs">
        <select value={activeDs} onChange={(e) => setDatasetId(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
          {(datasets?.items || []).map((d) => (
            <option key={d.id} value={d.id}>{d.name}</option>
          ))}
        </select>
        <input
          type="number"
          value={windowSec}
          onChange={(e) => setWindowSec(Number(e.target.value))}
          className="px-3 py-1.5 border border-slate-300 rounded bg-white w-28"
        />
        <button onClick={() => void runCorrelation()} className="px-4 py-1.5 bg-slate-900 text-white rounded font-medium">
          Build Correlation Graph
        </button>
      </div>

      {activeGraph && (
        <div className="bg-white border border-slate-200 rounded-lg p-4 text-xs space-y-2">
          <div className="font-semibold">
            Nodes: {activeGraph.node_count} | Edges: {activeGraph.edge_count}
          </div>
          <div className="text-slate-500">{activeGraph.summary?.causal_disclaimer}</div>
          <pre className="bg-slate-50 p-3 rounded border border-slate-200 max-h-72 overflow-auto">
            {JSON.stringify(activeGraph.edges?.slice(0, 30), null, 2)}
          </pre>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg p-4 text-xs">
        <h2 className="text-sm font-semibold mb-2">Saved Correlation Graphs</h2>
        <ul className="divide-y divide-slate-100">
          {(graphs?.items || []).map((g) => (
            <li key={g.id} className="py-2 flex justify-between">
              <span>{g.name}</span>
              <span className="text-slate-500">{g.node_count} nodes / {g.edge_count} edges</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
