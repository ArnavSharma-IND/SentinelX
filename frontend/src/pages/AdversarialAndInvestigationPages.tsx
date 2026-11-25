import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

export function AdversarialTestingPage() {
  const [baseline, setBaseline] = useState("P1");
  const [runResult, setRunResult] = useState<any>(null);

  const { data: scenarios } = useQuery({
    queryKey: ["attack-scenarios"],
    queryFn: () => apiFetch<{ items: any[] }>("/attacks/scenarios"),
  });

  const runSuite = async () => {
    const res = await apiFetch<any>("/attacks/run", {
      method: "POST",
      body: JSON.stringify({ baseline_mode: baseline }),
    });
    setRunResult(res);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Adversarial Testing</h1>
        <p className="text-xs text-slate-500 mt-1">
          Evaluate 14 synthetic prompt-injection scenarios across baselines B1–B4 and SentinelX (P1).
        </p>
      </div>

      <div className="flex gap-3 items-center text-xs">
        <select value={baseline} onChange={(e) => setBaseline(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
          <option value="B1">B1 — Traditional ML</option>
          <option value="B2">B2 — ML + Conventional LLM</option>
          <option value="B3">B3 — Conventional Delimiter Defense</option>
          <option value="B4">B4 — Provenance-Aware Separation</option>
          <option value="P1">P1 — Complete SentinelX</option>
        </select>
        <button onClick={() => void runSuite()} className="px-4 py-1.5 bg-slate-900 text-white rounded font-medium">
          Run Adversarial Suite
        </button>
        {runResult && (
          <span className="font-medium text-slate-800">
            ASR: {runResult.attack_success_rate_pct}% ({runResult.successful_injections}/{runResult.total_attempts}) [Synthetic]
          </span>
        )}
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Code</th>
              <th>Category</th>
              <th>Target Field</th>
              <th>Expected Behavior</th>
            </tr>
          </thead>
          <tbody>
            {(scenarios?.items || []).map((s) => (
              <tr key={s.id} className="border-b border-slate-100">
                <td className="py-2 font-mono">{s.scenario_code}</td>
                <td>{s.category}</td>
                <td className="font-mono">{s.target_field}</td>
                <td>{s.expected_behavior}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function InvestigationPage() {
  const qc = useQueryClient();
  const [datasetId, setDatasetId] = useState("");
  const [title, setTitle] = useState("Incident Investigation");
  const [query, setQuery] = useState("Analyze suspicious activity and potential prompt injection attempts");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data: datasets } = useQuery({ queryKey: ["datasets"], queryFn: () => apiFetch<{ items: any[] }>("/datasets") });
  const { data: investigations } = useQuery({ queryKey: ["investigations"], queryFn: () => apiFetch<{ items: any[] }>("/investigations") });
  const { data: detail } = useQuery({
    queryKey: ["investigation-detail", selectedId],
    queryFn: () => apiFetch<any>(`/investigations/${selectedId}`),
    enabled: Boolean(selectedId),
  });

  const activeDs = datasetId || datasets?.items?.[0]?.id || "";

  const startInvestigation = async () => {
    if (!activeDs) return;
    const res = await apiFetch<{ id: string }>("/investigations", {
      method: "POST",
      body: JSON.stringify({ dataset_id: activeDs, title, query }),
    });
    setSelectedId(res.id);
    void qc.invalidateQueries({ queryKey: ["investigations"] });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">AI Investigation</h1>
        <p className="text-xs text-slate-500 mt-1">
          Evidence-grounded investigation with FAISS retrieval, deterministic claim verification, and confidence-aware abstention.
        </p>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 text-xs max-w-2xl">
        <div className="flex gap-3">
          <select value={activeDs} onChange={(e) => setDatasetId(e.target.value)} className="px-3 py-1.5 border border-slate-300 rounded bg-white">
            {(datasets?.items || []).map((d) => (
              <option key={d.id} value={d.id}>{d.name}</option>
            ))}
          </select>
          <input value={title} onChange={(e) => setTitle(e.target.value)} className="flex-1 px-3 py-1.5 border border-slate-300 rounded" />
        </div>
        <textarea value={query} onChange={(e) => setQuery(e.target.value)} rows={2} className="w-full px-3 py-1.5 border border-slate-300 rounded" />
        <button onClick={() => void startInvestigation()} className="px-4 py-1.5 bg-slate-900 text-white rounded font-medium">
          Run Evidence-Grounded Investigation
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <h2 className="text-sm font-semibold mb-2">Investigations</h2>
          <ul className="divide-y divide-slate-100">
            {(investigations?.items || []).map((i) => (
              <li
                key={i.id}
                onClick={() => setSelectedId(i.id)}
                className="py-2 cursor-pointer hover:bg-slate-50"
              >
                <div className="font-medium">{i.title}</div>
                <div className="text-slate-500">{i.confidence_tier} | Provider: {i.provider_used}</div>
              </li>
            ))}
          </ul>
        </div>
        <div className="lg:col-span-2 bg-white border border-slate-200 rounded-lg p-4 space-y-3">
          <h2 className="text-sm font-semibold">Verified Claims & Assessment</h2>
          {!detail ? (
            <div className="text-slate-500">Select an investigation to inspect verified claims.</div>
          ) : (
            <>
              <div className="grid grid-cols-3 gap-2 bg-slate-50 p-2 rounded border border-slate-200">
                <div>Confidence Tier: <b>{detail.confidence_tier}</b></div>
                <div>Evidence Support: <b>{(detail.evidence_support_score * 100).toFixed(0)}%</b></div>
                <div>Stat. Anomaly: <b>{detail.statistical_anomaly_score}</b></div>
              </div>
              <p className="text-slate-800 whitespace-pre-wrap">{detail.summary}</p>
              <div className="space-y-2">
                {(detail.claims || []).map((c: any) => (
                  <div key={c.id} className="border border-slate-200 rounded p-2">
                    <div className="font-medium">{c.claim_text}</div>
                    <div className="text-slate-500 mt-1">
                      Status: <b>{c.verification?.status}</b> | Confidence: {c.verification?.confidence} — {c.verification?.explanation}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export function EvidenceExplorerPage() {
  const { data } = useQuery({ queryKey: ["events-ev"], queryFn: () => apiFetch<{ items: any[] }>("/events?limit=50") });
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold text-slate-900">Evidence Explorer</h1>
      <p className="text-xs text-slate-500">Cryptographic SHA-256 evidence integrity index across ingested records.</p>
      <div className="bg-white border border-slate-200 rounded-lg p-4 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Event ID</th>
              <th>Type</th>
              <th>Integrity Hash (SHA-256)</th>
              <th>Malformed</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items || []).map((e) => (
              <tr key={e.id} className="border-b border-slate-100">
                <td className="py-2 font-mono">{e.id.slice(0, 12)}</td>
                <td>{e.event_type}</td>
                <td className="font-mono text-[11px]">{e.integrity_hash}</td>
                <td>{e.is_malformed ? "Yes" : "No"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
