import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  FileSearch,
  FlaskConical,
  GitFork,
  Layers,
  Moon,
  ScrollText,
  ShieldCheck,
  Sparkles,
  Sun,
} from "lucide-react";
import { SentinelXLogo } from "../components/SentinelXLogo";
import { useAuth } from "../hooks/useAuth";
import { useTheme } from "../hooks/useTheme";

const ARCHITECTURE_STEPS = [
  {
    step: "01",
    title: "Security Data Ingestion",
    detail: "Parses CSV, JSON, JSONL, Syslog, and web logs while preserving raw payloads and SHA-256 hashes.",
  },
  {
    step: "02",
    title: "Field-Level Provenance Classification",
    detail: "Attributes each field to collector, system, application, or externally controlled origin.",
  },
  {
    step: "03",
    title: "Dual-Channel Processing",
    detail: "Separates Channel A (structured telemetry) from Channel B (isolated untrusted text & injection indicators).",
  },
  {
    step: "04",
    title: "Threat Detection & Event Correlation",
    detail: "Runs ML models strictly on Channel A features and constructs non-causal temporal/IP correlation graphs.",
  },
  {
    step: "05",
    title: "Evidence-Grounded AI Investigation",
    detail: "Retrieves provenance-constrained context and generates structured findings with explicit [EVIDENCE_REF] citations.",
  },
  {
    step: "06",
    title: "Deterministic Claim Verification",
    detail: "Verifies factual assertions against immutable evidence snapshots and enforces confidence-aware abstention.",
  },
  {
    step: "07",
    title: "Analyst Review & Final Assessment",
    detail: "Presents verified, unsupported, and conflicting states transparently for human-in-the-loop decisions.",
  },
];

const CAPABILITIES = [
  {
    icon: ScrollText,
    title: "Security Log Ingestion",
    desc: "Multi-format ingestion preserving malformed records, raw payloads, and cryptographic dataset hashes.",
  },
  {
    icon: ShieldCheck,
    title: "Field-Level Provenance",
    desc: "Explicit origin attribution distinguishing syntactic structure from operational trustworthiness.",
  },
  {
    icon: Layers,
    title: "Dual-Channel Isolation",
    desc: "Strict boundary between Channel A structured features and Channel B untrusted log text.",
  },
  {
    icon: Activity,
    title: "ML-Based Threat Detection",
    desc: "Isolation Forest, Random Forest, and One-Class SVM scoring on validated Channel A telemetry.",
  },
  {
    icon: GitFork,
    title: "Temporal & Event Correlation",
    desc: "Shared-IP and time-window relationship graphs presented as investigative context, not causation.",
  },
  {
    icon: Sparkles,
    title: "AI-Assisted Investigation",
    desc: "Provenance-constrained retrieval supporting offline deterministic mode and explicit live provider errors.",
  },
  {
    icon: FileSearch,
    title: "Evidence Explorer",
    desc: "Traceable evidence snapshots with SHA-256 integrity checks and tamper-detection verification.",
  },
  {
    icon: AlertTriangle,
    title: "Adversarial Evaluation",
    desc: "40-scenario indirect prompt-injection suite evaluating baselines B1–B4 against P1.",
  },
  {
    icon: FlaskConical,
    title: "Research Reproducibility",
    desc: "Versioned metric schemas (v2.2–v2.5), Merkle roots, external anchors, and CSV export.",
  },
];

const RESEARCH_PILLARS = [
  "Provenance-aware dual-channel architecture",
  "Injection-resilient analysis",
  "Evidence-grounded threat intelligence",
  "Deterministic claim verification",
  "Confidence-aware abstention",
  "Reproducible adversarial evaluation",
];

export function LandingPage() {
  const { user } = useAuth();
  const { theme, toggleTheme } = useTheme();

  return (
    <div className="min-h-screen flex flex-col bg-[var(--sx-bg)] text-[var(--sx-text)]">
      {/* Editorial Top Bar */}
      <header className="sticky top-0 z-30 border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface)]/95 backdrop-blur-sm">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <Link to="/" className="shrink-0">
            <SentinelXLogo size={28} />
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-xs text-[var(--sx-muted)]">
            <a href="#architecture" className="hover:text-[var(--sx-text)] transition-colors">
              Architecture
            </a>
            <a href="#capabilities" className="hover:text-[var(--sx-text)] transition-colors">
              Capabilities
            </a>
            <a href="#research" className="hover:text-[var(--sx-text)] transition-colors">
              Research
            </a>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
              className="p-2 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)] hover:border-[var(--sx-border)] transition-colors"
            >
              {theme === "light" ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
            </button>
            <Link
              to={user ? "/app/overview" : "/login"}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full border border-[var(--sx-border)] text-xs font-medium text-[var(--sx-text)] hover:bg-[var(--sx-accent-soft)] transition-colors"
            >
              <span>{user ? "Open Workspace" : "Sign In"}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section */}
        <section className="max-w-6xl mx-auto px-4 sm:px-6 py-14 sm:py-20 border-b border-[var(--sx-border-subtle)] sx-enter">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-7 space-y-6">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[11px] uppercase tracking-[0.12em] text-[var(--sx-muted)]">
                <span className="w-1.5 h-1.5 rounded-full bg-[var(--sx-accent)]" />
                <span>Provenance-Aware Cybersecurity Research Framework</span>
              </div>

              <h1 className="font-editorial text-4xl sm:text-5xl lg:text-[3.25rem] leading-[1.08] tracking-tight text-[var(--sx-text)]">
                Trust Evidence.
                <br />
                Detect Deception.
                <br />
                <span className="text-[var(--sx-accent)]">Investigate with Intelligence.</span>
              </h1>

              <p className="text-sm sm:text-base text-[var(--sx-muted)] leading-relaxed max-w-2xl">
                An evidence-centric, provenance-aware cybersecurity framework designed to analyse security telemetry,
                isolate untrusted content, detect suspicious activity and generate verifiable threat intelligence.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <Link
                  to="/app/overview"
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full bg-[var(--sx-accent)] text-white text-xs font-medium hover:opacity-90 transition-opacity"
                >
                  <span>Explore Platform</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
                <a
                  href="#architecture"
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full border border-[var(--sx-border)] text-xs font-medium text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)] transition-colors"
                >
                  <span>Research &amp; Architecture</span>
                </a>
              </div>
            </div>

            {/* Restrained Dual-Channel Architectural Diagram */}
            <div className="lg:col-span-5">
              <div className="rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface)] p-5 space-y-4">
                <div className="flex items-center justify-between border-b border-[var(--sx-border-subtle)] pb-3">
                  <span className="text-[10px] font-medium uppercase tracking-[0.12em] text-[var(--sx-muted)]">
                    Dual-Channel Flow Model
                  </span>
                  <span className="font-mono-tech text-[10px] text-[var(--sx-accent)]">P1 ARCHITECTURE</span>
                </div>

                <div className="space-y-3 text-xs">
                  <div className="rounded border border-[var(--sx-accent)] bg-[var(--sx-accent-soft)] p-3.5">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-[var(--sx-text)]">Channel A — Structured Evidence</span>
                      <span className="font-mono-tech text-[10px] text-[var(--sx-accent)]">TRUSTED SCHEMA</span>
                    </div>
                    <p className="mt-1 text-[11px] text-[var(--sx-muted)]">
                      Normalized IPs, ports, timestamps, protocols &rarr; ML Detection &amp; Correlation.
                    </p>
                  </div>

                  <div className="flex items-center justify-center gap-2 py-0.5 text-[10px] font-mono-tech text-[var(--sx-muted)]">
                    <span className="h-px flex-1 bg-[var(--sx-border-subtle)]" />
                    <span>CONTROLLED INFORMATION GATE</span>
                    <span className="h-px flex-1 bg-[var(--sx-border-subtle)]" />
                  </div>

                  <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3.5">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-[var(--sx-text)]">Channel B — Untrusted Text</span>
                      <span className="font-mono-tech text-[10px] text-[var(--sx-high)]">ISOLATED</span>
                    </div>
                    <p className="mt-1 text-[11px] text-[var(--sx-muted)]">
                      Log messages, headers, URLs &rarr; Contamination scoring &amp; bounded context.
                    </p>
                  </div>

                  <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-3.5 flex items-center justify-between">
                    <div>
                      <div className="font-medium text-[var(--sx-text)]">Deterministic Claim Verifier</div>
                      <div className="text-[11px] text-[var(--sx-muted)]">
                        Snapshot SHA-256 &amp; confidence-aware abstention
                      </div>
                    </div>
                    <ShieldCheck className="w-4 h-4 text-[var(--sx-accent)] shrink-0" />
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Architecture Preview */}
        <section id="architecture" className="max-w-6xl mx-auto px-4 sm:px-6 py-14 border-b border-[var(--sx-border-subtle)]">
          <div className="mb-8">
            <div className="text-[10px] font-medium uppercase tracking-[0.14em] text-[var(--sx-muted)]">
              System Pipeline
            </div>
            <h2 className="font-editorial text-2xl sm:text-3xl text-[var(--sx-text)] mt-1">
              End-to-End Provenance-Aware Architecture
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3.5">
            {ARCHITECTURE_STEPS.map((s) => (
              <div
                key={s.step}
                className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 flex flex-col justify-between"
              >
                <div>
                  <div className="font-mono-tech text-[11px] text-[var(--sx-accent)]">STAGE {s.step}</div>
                  <h3 className="mt-1.5 text-sm font-medium text-[var(--sx-text)]">{s.title}</h3>
                  <p className="mt-1.5 text-xs text-[var(--sx-muted)] leading-relaxed">{s.detail}</p>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Core Capabilities */}
        <section id="capabilities" className="max-w-6xl mx-auto px-4 sm:px-6 py-14 border-b border-[var(--sx-border-subtle)]">
          <div className="mb-8">
            <div className="text-[10px] font-medium uppercase tracking-[0.14em] text-[var(--sx-muted)]">
              Implemented Modules
            </div>
            <h2 className="font-editorial text-2xl sm:text-3xl text-[var(--sx-text)] mt-1">
              Core Platform Capabilities
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              return (
                <div
                  key={cap.title}
                  className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-4 space-y-2"
                >
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-accent)]">
                      <Icon className="w-4 h-4" />
                    </div>
                    <h3 className="text-sm font-medium text-[var(--sx-text)]">{cap.title}</h3>
                  </div>
                  <p className="text-xs text-[var(--sx-muted)] leading-relaxed">{cap.desc}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Research Identity */}
        <section id="research" className="max-w-6xl mx-auto px-4 sm:px-6 py-14">
          <div className="rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface)] p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            <div className="lg:col-span-7 space-y-4">
              <div className="text-[10px] font-medium uppercase tracking-[0.14em] text-[var(--sx-muted)]">
                Research Identity
              </div>
              <h2 className="font-editorial text-2xl text-[var(--sx-text)]">
                Controlled Information Flow for Verifiable Security Analysis
              </h2>
              <p className="text-xs sm:text-sm text-[var(--sx-muted)] leading-relaxed">
                SentinelX investigates how provenance-aware processing and controlled information flow can improve the
                resilience and evidential reliability of AI-assisted cybersecurity log analysis.
              </p>
              <div className="text-xs text-[var(--sx-muted)] pt-2 border-t border-[var(--sx-border-subtle)]">
                <div>
                  <span className="font-medium text-[var(--sx-text)]">Author:</span> Arnav Sharma &bull; Institute of
                  Engineering &amp; Management, Kolkata (CSE-AI, 2026–2027)
                </div>
                <div className="mt-0.5">
                  <span className="font-medium text-[var(--sx-text)]">Mentor:</span> Prof. Anjan Kumar Payra
                </div>
              </div>
            </div>

            <div className="lg:col-span-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-2">
              {RESEARCH_PILLARS.map((item) => (
                <div
                  key={item}
                  className="px-3.5 py-2.5 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-xs text-[var(--sx-text)] flex items-center gap-2"
                >
                  <span className="w-1.5 h-1.5 rounded-full bg-[var(--sx-accent)] shrink-0" />
                  <span>{item}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-[var(--sx-border-subtle)] bg-[var(--sx-surface)]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-[var(--sx-muted)]">
          <div className="space-y-1">
            <SentinelXLogo size={22} />
            <p className="text-[11px] max-w-md">
              Provenance-Aware Dual-Channel AI Framework for Injection-Resilient Cybersecurity Log Analysis.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <a href="#architecture" className="hover:text-[var(--sx-text)]">
              Architecture
            </a>
            <a href="#research" className="hover:text-[var(--sx-text)]">
              Research
            </a>
            <Link to="/app/overview" className="hover:text-[var(--sx-text)]">
              Platform Access
            </Link>
            <Link to="/login" className="hover:text-[var(--sx-text)]">
              Sign In
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
