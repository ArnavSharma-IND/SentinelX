import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";

export function IngestionPage() {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [isSynthetic, setIsSynthetic] = useState(true);
  const [file, setFile] = useState<File | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const { data: datasets } = useQuery({
    queryKey: ["datasets"],
    queryFn: () => apiFetch<{ items: any[] }>("/datasets"),
  });

  const { data: jobs } = useQuery({
    queryKey: ["ingestion-jobs"],
    queryFn: () => apiFetch<{ items: any[] }>("/ingestion"),
  });

  const onUploadAndIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !name) return;
    setStatusMsg("Uploading...");
    const form = new FormData();
    form.append("file", file);
    form.append("name", name);
    form.append("is_synthetic", String(isSynthetic));
    const up = await apiFetch<{ dataset_id: string; source_file_id: string }>("/datasets/upload", {
      method: "POST",
      body: form,
    });
    setStatusMsg("Running ingestion & provenance classification...");
    const job = await apiFetch<{ processed_records: number; malformed_records: number }>("/ingestion/start", {
      method: "POST",
      body: JSON.stringify({ dataset_id: up.dataset_id, source_file_id: up.source_file_id }),
    });
    setStatusMsg(`Completed: ${job.processed_records} processed, ${job.malformed_records} malformed.`);
    void qc.invalidateQueries({ queryKey: ["datasets"] });
    void qc.invalidateQueries({ queryKey: ["ingestion-jobs"] });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">Data Ingestion</h1>
        <p className="text-xs text-slate-500 mt-1">
          Upload CSV, JSON, JSONL, Syslog, Apache/Nginx, or plain-text security logs with SHA-256 integrity hashing.
        </p>
      </div>

      <form onSubmit={onUploadAndIngest} className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 max-w-xl">
        <div>
          <label className="block text-xs font-medium text-slate-700 mb-1">Dataset Name</label>
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. CICIDS2017 Sample or Synthetic Web Logs"
            className="w-full px-3 py-2 border border-slate-300 rounded text-sm"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-700 mb-1">Log File</label>
          <input type="file" required onChange={(e) => setFile(e.target.files?.[0] || null)} className="text-xs" />
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-700">
          <input type="checkbox" checked={isSynthetic} onChange={(e) => setIsSynthetic(e.target.checked)} />
          Mark dataset as synthetic / demonstration data
        </label>
        <button type="submit" className="px-4 py-2 bg-slate-900 text-white rounded text-xs font-medium">
          Upload & Start Ingestion
        </button>
        {statusMsg && <div className="text-xs text-slate-700 bg-slate-100 p-2 rounded">{statusMsg}</div>}
      </form>

      <div className="bg-white border border-slate-200 rounded-lg p-4">
        <h2 className="text-sm font-semibold mb-3">Datasets</h2>
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Name</th>
              <th>Format</th>
              <th>Events</th>
              <th>Synthetic</th>
            </tr>
          </thead>
          <tbody>
            {(datasets?.items || []).map((d) => (
              <tr key={d.id} className="border-b border-slate-100">
                <td className="py-2 font-medium">{d.name}</td>
                <td>{d.source_format}</td>
                <td>{d.event_count}</td>
                <td>{d.is_synthetic ? "Yes (Synthetic)" : "No"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-4">
        <h2 className="text-sm font-semibold mb-3">Ingestion History</h2>
        <table className="w-full text-xs text-left">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2">Job ID</th>
              <th>Status</th>
              <th>Total</th>
              <th>Processed</th>
              <th>Malformed</th>
              <th>Duplicates</th>
            </tr>
          </thead>
          <tbody>
            {(jobs?.items || []).map((j) => (
              <tr key={j.id} className="border-b border-slate-100">
                <td className="py-2 font-mono">{j.id.slice(0, 8)}</td>
                <td>{j.status}</td>
                <td>{j.total_records}</td>
                <td>{j.processed_records}</td>
                <td>{j.malformed_records}</td>
                <td>{j.duplicate_records}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
