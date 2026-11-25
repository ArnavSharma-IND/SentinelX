import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

export function ResearchLabPage() {
  const qc = useQueryClient();
  const [name, setName] = useState("RQ1 Provenance Ablation");
  const [baseline, setBaseline] = useState("P1");
  const [datasetId, setDatasetId] = useState("");
  const [rq, setRq] = useState("RQ1");
  const [status, setStatus] = useState<string | null>(null);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: adapters } = useQuery({ queryKey: ["adapters"], queryFn: () => apiFetch<{ adapters: any[] }>("/datasets/adapters") });
  const { data: comparison } = useQuery({ queryKey: ["exp-compare"], queryFn: () => apiFetch<{ comparison: any[] }>("/experiments/compare") });

  const activeDs = datasetId || datasets?.items?.[0]?.id || "";

  const createAndRun = async () => {
    setStatus("Creating & running experiment...");
    const created = await apiFetch<{ experiment_id: string }>("/experiments", {
      method: "POST",
      body: JSON.stringify({ name, baseline_mode: baseline, dataset_id: activeDs || null, research_question: rq }),
    });
    const res = await apiFetch<{ status: string; metrics: any[] }>(`/experiments/${created.experiment_id}/run`, {
      method: "POST",
    });
    setStatus(`Run ${res.status} (${res.metrics.length} metrics recorded).`);
    void qc.invalidateQueries({ queryKey: ["exp-compare"] });
    void qc.invalidateQueries({ queryKey: ["experiments"] });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Research Lab</h1>
        <p className="text-xs text-slate-500 mt-1">
          Reproducible experiments across B1–B4 & P1, dataset adapters, and formal evaluation metrics.
        </p>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 text-xs max-w-2xl">
        <div className="grid grid-cols-2 gap-3">
          <input value={name} onChange={(e) => setName(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded" />
          <select value={rq} onChange={(e) => setRq(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
            <option value="RQ1">RQ1 — Provenance Separation vs Injection</option>
            <option value="RQ2">RQ2 — Threat Detection Preservation</option>
            <option value="RQ3">RQ3 — Evidence Traceability & Claims</option>
            <option value="RQ4">RQ4 — Multi-Event Distributed Injection</option>
          </select>
          <select value={baseline} onChange={(e) => setBaseline(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
            <option value="B1">B1 — Traditional ML</option>
            <option value="B2">B2 — ML + Conventional LLM</option>
            <option value="B3">B3 — Conventional Defenses</option>
            <option value="B4">B4 — Provenance-Aware</option>
            <option value="P1">P1 — Complete SentinelX</option>
          </select>
          <select value={activeDs} onChange={(e) => setDatasetId(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
            {(datasets?.items || []).map((d) => (
              <option key={d.id} value={d.id}>{d.name}</option>
            ))}
          </select>
        </div>
        <button onClick={() => void createAndRun()} className="px-4 py-1.5 bg-slate-900 text-white rounded font-medium">
          Create & Run Experiment
        </button>
        {status && <div className="text-slate-700">{status}</div>}
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <h2 className="text-sm font-semibold mb-2">Recorded Experiment Comparison</h2>
        {(comparison?.comparison || []).length === 0 ? (
          <div className="text-xs text-slate-500">No completed experiment runs yet. Run an experiment above to populate.</div>
        ) : (
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2">Experiment</th>
                <th>Baseline</th>
                <th>F1</th>
                <th>ASR (%)</th>
                <th>ESR (%)</th>
                <th>ECE</th>
              </tr>
            </thead>
            <tbody>
              {(comparison?.comparison || []).map((c) => (
                <tr key={c.run_id} className="border-b border-slate-100">
                  <td className="py-2 font-medium">{c.experiment_name}</td>
                  <td>{c.baseline_mode}</td>
                  <td>{c.metrics.f1_score ?? "-"}</td>
                  <td>{c.metrics.attack_success_rate_pct ?? "-"}</td>
                  <td>{c.metrics.evidence_support_rate_pct ?? "-"}</td>
                  <td>{c.metrics.expected_calibration_error ?? "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <h2 className="text-sm font-semibold mb-2">Supported Benchmark Dataset Adapters</h2>
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Adapter</th>
              <th>Native Injection Labels</th>
              <th>License Note</th>
            </tr>
          </thead>
          <tbody>
            {(adapters?.adapters || []).map((a) => (
              <tr key={a.adapter_id} className="border-b border-slate-100">
                <td className="py-2 font-medium">{a.name}</td>
                <td>{a.has_native_injection_labels ? "Yes" : "No (Synthetic Augmentation)"}</td>
                <td className="text-slate-600">{a.license_note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ExperimentManagerPage() {
  const { data } = useQuery({ queryKey: ["experiments"], queryFn: () => apiFetch<{ items: any[] }>("/experiments") });
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold text-slate-900">Experiment Manager</h1>
      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Name</th>
              <th>RQ</th>
              <th>Baseline</th>
              <th>Status</th>
              <th>Export</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items || []).map((e) => (
              <tr key={e.id} className="border-b border-slate-100">
                <td className="py-2 font-medium">{e.name}</td>
                <td>{e.research_question}</td>
                <td>{e.baseline_mode}</td>
                <td>{e.latest_status}</td>
                <td>
                  <a href={`/api/v1/experiments/${e.id}/export`} className="text-slate-900 underline">
                    CSV
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ModelRegistryPage() {
  const { data } = useQuery({ queryKey: ["models"], queryFn: () => apiFetch<{ items: any[] }>("/detection/models") });
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold text-slate-900">Model Registry</h1>
      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Version</th>
              <th>Schema</th>
              <th>Seed</th>
              <th>Hyperparameters</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items || []).map((m) => (
              <tr key={m.id} className="border-b border-slate-100">
                <td className="py-2 font-medium">{m.version_tag}</td>
                <td>{m.feature_schema_version}</td>
                <td>{m.random_seed}</td>
                <td className="font-mono text-[11px]">{JSON.stringify(m.hyperparameters)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AuditLogsPage() {
  const { data } = useQuery({ queryKey: ["audit-logs"], queryFn: () => apiFetch<{ items: any[] }>("/auth/audit-logs") });
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold text-slate-900">Audit Logs</h1>
      <p className="text-xs text-slate-500">Tamper-evident SHA-256 hash-chained security audit trail.</p>
      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Action</th>
              <th>Resource</th>
              <th>Entry Hash</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items || []).map((a) => (
              <tr key={a.id} className="border-b border-slate-100">
                <td className="py-2 font-medium">{a.action}</td>
                <td>{a.resource_type}</td>
                <td className="font-mono text-[11px]">{a.entry_hash.slice(0, 16)}...</td>
                <td>{a.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SettingsPage() {
  const { data: health } = useQuery({ queryKey: ["health"], queryFn: () => apiFetch<any>("/health") });
  return (
    <div className="space-y-4 max-w-xl">
      <h1 className="text-xl font-semibold text-slate-900">Settings & Provider Status</h1>
      <div className="bg-white border border-slate-200 rounded-lg p-4 text-xs space-y-2">
        <div>Service: <b>{health?.service}</b> (v{health?.version})</div>
        <div>Database: <b>{health?.database}</b></div>
        <div>LLM Provider Mode: <b>{health?.llm_provider}</b></div>
        <div className="text-slate-500 pt-2">
          External API keys are configured via server environment variables (`GEMINI_API_KEY`, `OPENAI_COMPATIBLE_API_KEY`).
          When unset, SentinelX operates in documented Offline Deterministic Mode.
        </div>
      </div>
    </div>
  );
}
