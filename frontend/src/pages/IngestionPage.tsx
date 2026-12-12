import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Upload } from "lucide-react";
import { apiFetch } from "../services/api";
import { EmptyState, ErrorState, LoadingState, PageHeader, StatusPill } from "../components/ui";

const SUPPORTED_EXT = [".csv", ".json", ".jsonl", ".log", ".txt"];

export function IngestionPage() {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [isSynthetic, setIsSynthetic] = useState(true);
  const [licenseInfo, setLicenseInfo] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [stepMsg, setStepMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const { data: datasets, isLoading: dsLoading, error: dsError, refetch: refetchDs } = useQuery({
    queryKey: ["datasets"],
    queryFn: () => apiFetch<{ items: any[] }>("/datasets"),
  });

  const { data: jobs, isLoading: jobsLoading } = useQuery({
    queryKey: ["ingestion-jobs"],
    queryFn: () => apiFetch<{ items: any[] }>("/ingestion"),
  });

  const handleFileSelect = (f: File | null) => {
    setErrorMsg(null);
    if (!f) {
      setFile(null);
      return;
    }
    const lower = f.name.toLowerCase();
    const ok = SUPPORTED_EXT.some((ext) => lower.endsWith(ext));
    if (!ok) {
      setErrorMsg(`Unsupported file format. Supported extensions: ${SUPPORTED_EXT.join(", ")}`);
      return;
    }
    setFile(f);
  };

  const onUploadAndIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !name.trim()) return;
    setErrorMsg(null);
    setSubmitting(true);
    setStepMsg("Step 1/2: Uploading file & computing SHA-256...");
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("name", name.trim());
      form.append("is_synthetic", String(isSynthetic));
      if (licenseInfo.trim()) form.append("license_info", licenseInfo.trim());

      const up = await apiFetch<{ dataset_id: string; source_file_id: string }>("/datasets/upload", {
        method: "POST",
        body: form,
      });

      setStepMsg("Step 2/2: Parsing records & running provenance classification...");
      const job = await apiFetch<{
        status?: string;
        processed_records: number;
        malformed_records: number;
        duplicate_records?: number;
      }>("/ingestion/start", {
        method: "POST",
        body: JSON.stringify({ dataset_id: up.dataset_id, source_file_id: up.source_file_id }),
      });

      const outcomeLabel =
        job.malformed_records > 0 ? "Partial ingestion (malformed records preserved)" : "Ingestion completed";
      setStepMsg(
        `${outcomeLabel}: ${job.processed_records} processed, ${job.malformed_records} malformed, ${
          job.duplicate_records ?? 0
        } duplicates.`
      );
      setName("");
      setFile(null);
      void qc.invalidateQueries({ queryKey: ["datasets"] });
      void qc.invalidateQueries({ queryKey: ["ingestion-jobs"] });
    } catch (err) {
      setStepMsg(null);
      setErrorMsg(err instanceof Error ? err.message : "Upload or ingestion failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Data Ingestion"
        subtitle="Upload CSV, JSON, JSONL, Syslog, Apache/Nginx, or plain-text logs with SHA-256 integrity preservation."
      />

      <form
        onSubmit={onUploadAndIngest}
        className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-4 max-w-2xl"
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-[var(--sx-text)] mb-1">Dataset Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Sample Security Logs"
              className="w-full px-3 py-2 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--sx-text)] mb-1">License / Source Note (Optional)</label>
            <input
              type="text"
              value={licenseInfo}
              onChange={(e) => setLicenseInfo(e.target.value)}
              placeholder="e.g. Synthetic internal sample"
              className="w-full px-3 py-2 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] text-xs"
            />
          </div>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            handleFileSelect(e.dataTransfer.files?.[0] || null);
          }}
          className={`rounded-md border border-dashed p-5 text-center transition-colors ${
            dragActive
              ? "border-[var(--sx-accent)] bg-[var(--sx-accent-soft)]"
              : "border-[var(--sx-border)] bg-[var(--sx-surface-secondary)]"
          }`}
        >
          <Upload className="w-5 h-5 mx-auto text-[var(--sx-accent)] mb-2" />
          <div className="text-xs text-[var(--sx-text)]">
            {file ? (
              <span className="font-mono-tech">
                {file.name} ({(file.size / 1024).toFixed(1)} KB)
              </span>
            ) : (
              "Drag and drop a supported log file, or choose below"
            )}
          </div>
          <div className="mt-1 text-[11px] text-[var(--sx-muted)]">Supported: {SUPPORTED_EXT.join(", ")}</div>
          <input
            type="file"
            accept={SUPPORTED_EXT.join(",")}
            onChange={(e) => handleFileSelect(e.target.files?.[0] || null)}
            className="mt-3 text-xs text-[var(--sx-muted)]"
          />
        </div>

        <label className="flex items-center gap-2 text-xs text-[var(--sx-text)]">
          <input type="checkbox" checked={isSynthetic} onChange={(e) => setIsSynthetic(e.target.checked)} />
          Mark dataset as synthetic / demonstration data
        </label>

        <div className="flex items-center gap-3">
          <button
            type="submit"
            disabled={submitting || !file || !name.trim()}
            className="px-4 py-2 rounded bg-[var(--sx-accent)] text-white text-xs font-medium disabled:opacity-50"
          >
            {submitting ? "Processing..." : "Upload & Start Ingestion"}
          </button>
        </div>

        {stepMsg && (
          <div className="text-xs text-[var(--sx-text)] bg-[var(--sx-accent-soft)] border border-[var(--sx-accent)] p-2.5 rounded">
            {stepMsg}
          </div>
        )}
        {errorMsg && <ErrorState title="Ingestion Error" message={errorMsg} />}
      </form>

      {/* Registered Datasets */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-editorial text-sm text-[var(--sx-text)]">Registered Datasets</h2>
          <span className="text-[11px] text-[var(--sx-muted)]">
            UNSW-NB15 research partitions (`v1.2-unsw`, `v1.3-unsw`) are preserved read-only and do not contain Channel B prompt injections.
          </span>
        </div>

        {dsLoading ? (
          <LoadingState message="Loading datasets..." />
        ) : dsError ? (
          <ErrorState
            title="Failed to load datasets"
            message={dsError instanceof Error ? dsError.message : "Datasets API unavailable."}
            onRetry={() => void refetchDs()}
          />
        ) : !datasets?.items?.length ? (
          <EmptyState title="No datasets registered" description="Upload a supported file above to register a dataset." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--sx-border-subtle)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                  <th className="py-2 pr-3">Dataset ID</th>
                  <th className="pr-3">Name</th>
                  <th className="pr-3">Format</th>
                  <th className="pr-3">Events</th>
                  <th className="pr-3">Classification</th>
                </tr>
              </thead>
              <tbody>
                {datasets.items.map((d) => (
                  <tr key={d.id} className="border-b border-[var(--sx-border-subtle)] last:border-b-0">
                    <td className="py-2 pr-3 font-mono-tech text-[11px] text-[var(--sx-muted)]">{d.id.slice(0, 8)}</td>
                    <td className="pr-3 font-medium text-[var(--sx-text)]">{d.name}</td>
                    <td className="pr-3 font-mono-tech text-[11px]">{d.source_format || "N/A"}</td>
                    <td className="pr-3 tabular-nums">{d.event_count ?? "N/A"}</td>
                    <td className="pr-3">
                      <StatusPill label={d.is_synthetic ? "Synthetic" : "Dataset"} tone={d.is_synthetic ? "neutral" : "accent"} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Ingestion History */}
      <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3">
        <h2 className="font-editorial text-sm text-[var(--sx-text)]">Ingestion History</h2>
        {jobsLoading ? (
          <LoadingState message="Loading ingestion jobs..." />
        ) : !jobs?.items?.length ? (
          <EmptyState title="No ingestion jobs yet" description="Jobs appear here once a dataset is parsed." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--sx-border-subtle)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                  <th className="py-2 pr-3">Job ID</th>
                  <th className="pr-3">Status</th>
                  <th className="pr-3">Total</th>
                  <th className="pr-3">Processed</th>
                  <th className="pr-3">Malformed</th>
                  <th className="pr-3">Duplicates</th>
                </tr>
              </thead>
              <tbody>
                {jobs.items.map((j) => (
                  <tr key={j.id} className="border-b border-[var(--sx-border-subtle)] last:border-b-0">
                    <td className="py-2 pr-3 font-mono-tech text-[11px] text-[var(--sx-muted)]">{j.id.slice(0, 8)}</td>
                    <td className="pr-3">
                      <StatusPill
                        label={j.status}
                        tone={j.malformed_records > 0 ? "high" : j.status === "completed" ? "low" : "neutral"}
                      />
                    </td>
                    <td className="pr-3 tabular-nums">{j.total_records}</td>
                    <td className="pr-3 tabular-nums">{j.processed_records}</td>
                    <td className="pr-3 tabular-nums">{j.malformed_records}</td>
                    <td className="pr-3 tabular-nums">{j.duplicate_records}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
