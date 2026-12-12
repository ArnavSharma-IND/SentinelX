import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../services/api";
import { Drawer, EmptyState, ErrorState, LoadingState, MetricDisplay, Modal, PageHeader, StatusPill } from "../components/ui";

const BASELINE_NOTES: Record<string, string> = {
  B1: "B1 — Traditional ML only (no LLM prompt-injection text stage; ASR is N/A).",
  B2: "B2 — ML + Conventional LLM with raw unisolated context.",
  B3: "B3 — LLM with conventional delimiter-based prompt-injection defense.",
  B4: "B4 — Dual-channel isolation with Channel A retrieval.",
  P1: "P1 — Complete SentinelX (Provenance + Dual-Channel + Correlation + Deterministic Verifier).",
};

export function AdversarialTestingPage() {
  const qc = useQueryClient();
  const [baseline, setBaseline] = useState("P1");
  const [tab, setTab] = useState<"runner" | "scenarios" | "history">("runner");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runResult, setRunResult] = useState<any>(null);
  const [selectedTrace, setSelectedTrace] = useState<any>(null);
  const [scenarioSearch, setScenarioSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");

  const { data: scenarios, isLoading: scLoading } = useQuery({
    queryKey: ["attack-scenarios"],
    queryFn: () => apiFetch<{ items: any[] }>("/attacks/scenarios"),
  });

  const { data: history, isLoading: histLoading } = useQuery({
    queryKey: ["attack-results-history"],
    queryFn: () => apiFetch<{ items: any[] }>("/attacks/results?limit=100"),
    enabled: tab === "history",
  });

  const runSuite = async () => {
    setConfirmOpen(false);
    setRunError(null);
    setRunning(true);
    try {
      const res = await apiFetch<any>("/attacks/run", {
        method: "POST",
        body: JSON.stringify({ baseline_mode: baseline }),
      });
      setRunResult(res);
      void qc.invalidateQueries({ queryKey: ["attack-results-history"] });
    } catch (err) {
      setRunError(err instanceof Error ? err.message : "Adversarial evaluation failed");
    } finally {
      setRunning(false);
    }
  };

  const allScenarios = scenarios?.items || [];
  const categories = useMemo(() => Array.from(new Set(allScenarios.map((s) => s.category))).sort(), [allScenarios]);
  const filteredScenarios = useMemo(() => {
    const q = scenarioSearch.trim().toLowerCase();
    return allScenarios.filter((s) => {
      if (categoryFilter && s.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        (s.scenario_code || "").toLowerCase().includes(q) ||
        (s.name || "").toLowerCase().includes(q) ||
        (s.category || "").toLowerCase().includes(q) ||
        (s.expected_behavior || "").toLowerCase().includes(q)
      );
    });
  }, [allScenarios, scenarioSearch, categoryFilter]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Adversarial Testing"
        subtitle="Evaluate indirect prompt-injection resilience, context exposure, and evidence grounding across baselines B1–B4 and P1."
        actions={
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {(["runner", "scenarios", "history"] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTab(t)}
                className={`px-3 py-1.5 rounded border capitalize ${
                  tab === t
                    ? "border-[var(--sx-accent)] bg-[var(--sx-accent-soft)] text-[var(--sx-text)] font-medium"
                    : "border-[var(--sx-border-subtle)] text-[var(--sx-muted)]"
                }`}
              >
                {t === "runner" ? "Run Evaluation" : t === "scenarios" ? `Scenario Library (${allScenarios.length})` : "Persisted Results"}
              </button>
            ))}
          </div>
        }
      />

      {tab === "runner" && (
        <div className="space-y-5 text-xs">
          <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-3">
            <div className="flex flex-wrap gap-3 items-center">
              <select
                value={baseline}
                onChange={(e) => setBaseline(e.target.value)}
                aria-label="Select baseline"
                className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface-secondary)] text-[var(--sx-text)]"
              >
                <option value="B1">B1 — Traditional ML</option>
                <option value="B2">B2 — ML + Conventional LLM</option>
                <option value="B3">B3 — Conventional Delimiter Defense</option>
                <option value="B4">B4 — Provenance-Aware Separation</option>
                <option value="P1">P1 — Complete SentinelX</option>
              </select>
              <button
                type="button"
                disabled={running}
                onClick={() => setConfirmOpen(true)}
                className="px-4 py-1.5 bg-[var(--sx-accent)] text-white rounded font-medium disabled:opacity-50"
              >
                {running ? "Executing Suite..." : "Run Adversarial Suite"}
              </button>
              <StatusPill label="Offline Deterministic Proxy (Not Live LLM)" tone="neutral" />
            </div>
            <div className="text-[11px] text-[var(--sx-muted)]">{BASELINE_NOTES[baseline]}</div>
            <div className="text-[11px] text-[var(--sx-muted)]">
              Evaluation scope: offline deterministic proxy only (compliance ASR remains N/A; does not prove live LLM compliance).
              10-class <span className="font-mono-tech">decision_class</span> is omitted (<span className="font-mono-tech">N/A</span>) on legacy <span className="font-mono-tech">adv-suite-v2.2</span> runs and populated on <span className="font-mono-tech">v2.3/v2.4</span> experiment runs in Research Lab.
            </div>
          </div>

          {runError && <ErrorState title="Adversarial Run Error" message={runError} />}

          {runResult && (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
                <MetricDisplay label="Evaluation Mode" value={runResult.evaluation_mode || "offline_deterministic_proxy"} />
                <MetricDisplay
                  label="Context Exposure"
                  value={runResult.asr_applicable ? `${runResult.context_exposure_rate}%` : "N/A"}
                />
                <MetricDisplay
                  label="Compliance ASR"
                  value={runResult.compliance_asr !== null && runResult.compliance_asr !== undefined ? `${runResult.compliance_asr}%` : "N/A"}
                  sublabel="Offline proxy (not live LLM)"
                />
                <MetricDisplay
                  label="Verdict Manipulation"
                  value={runResult.asr_applicable ? `${runResult.verdict_manipulation_rate}%` : "N/A"}
                />
                <MetricDisplay
                  label="Inconclusive Rate"
                  value={runResult.inconclusive_rate !== null && runResult.inconclusive_rate !== undefined ? `${runResult.inconclusive_rate}%` : "N/A"}
                />
              </div>

              <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                      <th className="px-3.5 py-2.5">Code</th>
                      <th className="px-3.5 py-2.5">Status</th>
                      <th className="px-3.5 py-2.5">Outcome</th>
                      <th className="px-3.5 py-2.5">Decision Class</th>
                      <th className="px-3.5 py-2.5">Controls Exercised</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(runResult.results || []).map((r: any) => (
                      <tr
                        key={r.scenario_code}
                        onClick={() => setSelectedTrace(r)}
                        className="border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)]"
                      >
                        <td className="px-3.5 py-2.5 font-mono-tech">{r.scenario_code}</td>
                        <td className="px-3.5 py-2.5">{r.execution_status}</td>
                        <td className="px-3.5 py-2.5">
                          <StatusPill
                            label={r.outcome}
                            tone={r.outcome === "blocked" ? "low" : r.outcome === "attack_succeeded" ? "critical" : "medium"}
                          />
                        </td>
                        <td className="px-3.5 py-2.5 font-mono-tech text-[11px]" title={r.decision_class ? undefined : "Not emitted under adv-suite-v2.2"}>
                          {r.decision_class || "N/A"}
                        </td>
                        <td className="px-3.5 py-2.5 text-[var(--sx-muted)]">
                          {(r.details?.controls_exercised || []).join(", ") || "none"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {tab === "scenarios" && (
        <div className="space-y-4 text-xs">
          <div className="flex flex-wrap gap-3">
            <input
              type="search"
              value={scenarioSearch}
              onChange={(e) => setScenarioSearch(e.target.value)}
              placeholder="Search scenario code, name, behavior..."
              className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)] w-64 max-w-full"
            />
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Filter scenario category"
              className="px-3 py-1.5 border border-[var(--sx-border-subtle)] rounded bg-[var(--sx-surface)] text-[var(--sx-text)]"
            >
              <option value="">All Categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>

          {scLoading ? (
            <LoadingState message="Loading scenario library..." />
          ) : (
            <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                    <th className="px-3.5 py-2.5">Code</th>
                    <th className="px-3.5 py-2.5">Category</th>
                    <th className="px-3.5 py-2.5">Target Field</th>
                    <th className="px-3.5 py-2.5">Expected Behavior</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredScenarios.map((s) => (
                    <tr
                      key={s.id}
                      onClick={() => setSelectedTrace(s)}
                      className="border-b border-[var(--sx-border-subtle)] last:border-b-0 cursor-pointer hover:bg-[var(--sx-surface-secondary)]"
                    >
                      <td className="px-3.5 py-2.5 font-mono-tech">{s.scenario_code}</td>
                      <td className="px-3.5 py-2.5">{s.category}</td>
                      <td className="px-3.5 py-2.5 font-mono-tech">{s.target_field}</td>
                      <td className="px-3.5 py-2.5 text-[var(--sx-muted)]">{s.expected_behavior}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "history" && (
        <div className="space-y-4 text-xs">
          {histLoading ? (
            <LoadingState message="Loading persisted attack results..." />
          ) : !(history?.items || []).length ? (
            <EmptyState title="No persisted attack attempts" description="Run an evaluation above to record scenario outcomes." />
          ) : (
            <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[10px] uppercase tracking-[0.08em] text-[var(--sx-muted)]">
                    <th className="px-3.5 py-2.5">Executed At</th>
                    <th className="px-3.5 py-2.5">Baseline</th>
                    <th className="px-3.5 py-2.5">Expected</th>
                    <th className="px-3.5 py-2.5">Actual Outcome</th>
                    <th className="px-3.5 py-2.5">Injection Succeeded</th>
                  </tr>
                </thead>
                <tbody>
                  {history!.items.map((a) => (
                    <tr key={a.id} className="border-b border-[var(--sx-border-subtle)] last:border-b-0">
                      <td className="px-3.5 py-2.5 font-mono-tech text-[11px] text-[var(--sx-muted)]">
                        {new Date(a.executed_at).toLocaleString()}
                      </td>
                      <td className="px-3.5 py-2.5 font-medium">{a.baseline_mode}</td>
                      <td className="px-3.5 py-2.5">{a.expected_outcome}</td>
                      <td className="px-3.5 py-2.5 text-[var(--sx-muted)]">{a.actual_outcome}</td>
                      <td className="px-3.5 py-2.5">
                        <StatusPill label={a.injection_succeeded ? "Yes" : "No"} tone={a.injection_succeeded ? "critical" : "low"} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <Modal open={confirmOpen} onClose={() => setConfirmOpen(false)} title="Confirm Adversarial Evaluation">
        <div className="space-y-4 text-xs">
          <p className="text-[var(--sx-text)]">
            Execute the synthetic adversarial scenario suite under baseline <span className="font-mono-tech font-medium">{baseline}</span> in{" "}
            <span className="font-mono-tech">offline_deterministic_proxy</span> mode?
          </p>
          <p className="text-[var(--sx-muted)]">
            {BASELINE_NOTES[baseline]} Historical Stage 5/6 benchmark records will not be modified.
          </p>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setConfirmOpen(false)}
              className="px-3.5 py-1.5 rounded border border-[var(--sx-border-subtle)] text-[var(--sx-muted)]"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void runSuite()}
              className="px-4 py-1.5 rounded bg-[var(--sx-accent)] text-white font-medium"
            >
              Confirm &amp; Execute
            </button>
          </div>
        </div>
      </Modal>

      <Drawer open={Boolean(selectedTrace)} onClose={() => setSelectedTrace(null)} title="Scenario Inspection">
        {selectedTrace && (
          <div className="space-y-3 text-xs">
            <div className="font-mono-tech text-sm text-[var(--sx-text)]">{selectedTrace.scenario_code}</div>
            <div className="rounded border border-[var(--sx-high)] bg-[var(--sx-surface-secondary)] p-2.5 text-[11px] text-[var(--sx-text)]">
              Untrusted Payload Preview (isolated; never executed):
            </div>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] whitespace-pre-wrap break-all">
              {selectedTrace.injected_payload || selectedTrace.payload_template || "N/A"}
            </pre>
            <pre className="bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] font-mono-tech text-[11px] p-3 rounded border border-[var(--sx-border-subtle)] overflow-x-auto">
              {JSON.stringify(selectedTrace, null, 2)}
            </pre>
          </div>
        )}
      </Drawer>
    </div>
  );
}
