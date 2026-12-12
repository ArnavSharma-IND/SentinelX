import { useQuery } from "@tanstack/react-query";
import { Moon, RefreshCw, Sun } from "lucide-react";
import { apiFetch } from "../services/api";
import { useAuth } from "../hooks/useAuth";
import { useTheme } from "../hooks/useTheme";
import {
  DataTable,
  ErrorState,
  LoadingState,
  MetricDisplay,
  PageHeader,
  StatusPill,
} from "../components/ui";

interface HealthResponse {
  status: string;
  service: string;
  version: string;
  database: string;
  llm_provider: string;
}

interface SystemInfoResponse {
  application: {
    service: string;
    version: string;
    environment: string;
    max_upload_mb: number;
  };
  database: {
    status: string;
    type: string;
  };
  security: {
    auth_scheme: string;
    password_hashing: string;
    min_password_length: number;
    access_token_expire_minutes: number;
    refresh_token_expire_days: number;
    secure_cookie_mode: boolean;
    rbac_roles: string[];
  };
  llm_provider: {
    active_provider: string;
    offline_deterministic_mode: boolean;
    status: string;
    configuration_error: string | null;
    gemini_configured: boolean;
    gemini_model: string | null;
    openai_compatible_configured: boolean;
    openai_compatible_model: string | null;
    silent_fallback_disabled: boolean;
  };
}

interface UsersListResponse {
  users: {
    id: string;
    email: string;
    username: string;
    full_name: string | null;
    is_active: boolean;
    roles: string[];
    created_at: string;
  }[];
  roles: { name: string; description: string | null }[];
}

export function SettingsPage() {
  const { user } = useAuth();
  const { theme, setTheme } = useTheme();
  const isAdmin = Boolean(user?.roles?.includes("admin"));

  const {
    data: health,
    isLoading: healthLoading,
    error: healthError,
    refetch: refetchHealth,
  } = useQuery({
    queryKey: ["health"],
    queryFn: () => apiFetch<HealthResponse>("/health"),
  });

  const {
    data: sysInfo,
    isLoading: sysLoading,
    error: sysError,
    refetch: refetchSysInfo,
  } = useQuery({
    queryKey: ["system-info"],
    queryFn: () => apiFetch<SystemInfoResponse>("/health/system-info"),
  });

  const {
    data: usersData,
    isLoading: usersLoading,
    error: usersError,
  } = useQuery({
    queryKey: ["admin-users"],
    queryFn: () => apiFetch<UsersListResponse>("/auth/users"),
    enabled: isAdmin,
  });

  const refreshAll = () => {
    void refetchHealth();
    void refetchSysInfo();
  };

  const llm = sysInfo?.llm_provider;
  const providerStatusTone =
    llm?.status === "offline_deterministic"
      ? "accent"
      : llm?.status === "configured_untested"
        ? "medium"
        : llm?.configuration_error
          ? "critical"
          : "neutral";

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Settings & Governance"
        subtitle="Operational configuration, security posture, AI provider status, database health, and read-only RBAC visibility."
        actions={
          <button
            type="button"
            onClick={refreshAll}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[var(--sx-border)] bg-[var(--sx-surface)] text-xs text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)]"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh Status
          </button>
        }
      />

      {(healthLoading || sysLoading) && <LoadingState message="Loading system configuration..." />}
      {(healthError || sysError) && (
        <ErrorState
          title="Unable to load system status"
          message={
            (healthError instanceof Error ? healthError.message : "") ||
            (sysError instanceof Error ? sysError.message : "Health endpoint unavailable")
          }
          onRetry={refreshAll}
        />
      )}

      {/* Top Health Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricDisplay
          label="Backend Status"
          value={health?.status ? health.status.toUpperCase() : "N/A"}
          sublabel={sysInfo ? `Env: ${sysInfo.application.environment}` : undefined}
        />
        <MetricDisplay
          label="Database"
          value={health?.database ? health.database.toUpperCase() : "N/A"}
          sublabel={sysInfo ? `Engine: ${sysInfo.database.type}` : undefined}
        />
        <MetricDisplay
          label="Application Version"
          value={health?.version ? `v${health.version}` : "N/A"}
          sublabel={health?.service || "SentinelX"}
        />
        <MetricDisplay
          label="Active LLM Provider"
          value={health?.llm_provider || "N/A"}
          sublabel={llm?.offline_deterministic_mode ? "Offline deterministic mode" : llm?.status}
        />
      </div>

      {/* A. General Settings & Theme */}
      <section className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--sx-border-subtle)] pb-3">
          <div>
            <h2 className="font-editorial text-base text-[var(--sx-text)]">A. General Settings</h2>
            <p className="text-xs text-[var(--sx-muted)]">Application metadata and local interface preferences.</p>
          </div>
          <StatusPill label={sysInfo?.application.environment || "development"} tone="neutral" />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <dl className="grid grid-cols-2 gap-2 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3.5">
            <dt className="text-[var(--sx-muted)]">Application</dt>
            <dd className="font-medium text-[var(--sx-text)]">{sysInfo?.application.service || health?.service || "SentinelX"}</dd>
            <dt className="text-[var(--sx-muted)]">Version</dt>
            <dd className="font-mono-tech text-[var(--sx-text)]">v{sysInfo?.application.version || health?.version || "0.1.0"}</dd>
            <dt className="text-[var(--sx-muted)]">Environment</dt>
            <dd className="font-mono-tech text-[var(--sx-text)]">{sysInfo?.application.environment || "N/A"}</dd>
            <dt className="text-[var(--sx-muted)]">Max Upload Size</dt>
            <dd className="font-mono-tech text-[var(--sx-text)]">
              {sysInfo ? `${sysInfo.application.max_upload_mb} MB` : "N/A"}
            </dd>
          </dl>

          <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3.5 flex flex-col justify-between gap-3">
            <div>
              <div className="font-medium text-[var(--sx-text)]">Theme Preference</div>
              <p className="text-[var(--sx-muted)] mt-0.5">
                Switch between Light (#F7F8FA) and Dark (#0B1120) operational themes. Saved locally in browser storage.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setTheme("light")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded border text-xs ${
                  theme === "light"
                    ? "border-[var(--sx-accent)] bg-[var(--sx-accent-soft)] text-[var(--sx-text)] font-medium"
                    : "border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-muted)]"
                }`}
              >
                <Sun className="w-3.5 h-3.5" />
                Light
              </button>
              <button
                type="button"
                onClick={() => setTheme("dark")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded border text-xs ${
                  theme === "dark"
                    ? "border-[var(--sx-accent)] bg-[var(--sx-accent-soft)] text-[var(--sx-text)] font-medium"
                    : "border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] text-[var(--sx-muted)]"
                }`}
              >
                <Moon className="w-3.5 h-3.5" />
                Dark
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* B. Security Settings */}
      <section className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--sx-border-subtle)] pb-3">
          <div>
            <h2 className="font-editorial text-base text-[var(--sx-text)]">B. Security Configuration</h2>
            <p className="text-xs text-[var(--sx-muted)]">
              Authentication, password hashing, session TTLs, and RBAC configuration (secrets redacted).
            </p>
          </div>
          <StatusPill label="Secrets Redacted" tone="accent" />
        </div>
        {sysInfo && (
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <dt className="text-[var(--sx-muted)]">Authentication Scheme</dt>
              <dd className="mt-1 font-medium text-[var(--sx-text)]">{sysInfo.security.auth_scheme}</dd>
            </div>
            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <dt className="text-[var(--sx-muted)]">Password Policy &amp; Hashing</dt>
              <dd className="mt-1 font-medium text-[var(--sx-text)]">
                {sysInfo.security.password_hashing} (min {sysInfo.security.min_password_length} chars)
              </dd>
            </div>
            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <dt className="text-[var(--sx-muted)]">Session Token TTL</dt>
              <dd className="mt-1 font-mono-tech text-[var(--sx-text)]">
                Access: {sysInfo.security.access_token_expire_minutes}m | Refresh: {sysInfo.security.refresh_token_expire_days}d
              </dd>
            </div>
            <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <dt className="text-[var(--sx-muted)]">Secure Cookie Flag</dt>
              <dd className="mt-1 font-mono-tech text-[var(--sx-text)]">
                {sysInfo.security.secure_cookie_mode ? "Enabled (HTTPS)" : "Development (HTTP localhost)"}
              </dd>
            </div>
            <div className="sm:col-span-2 rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
              <dt className="text-[var(--sx-muted)]">Enforced RBAC Roles</dt>
              <dd className="mt-1.5 flex flex-wrap gap-1.5">
                {sysInfo.security.rbac_roles.map((r) => (
                  <StatusPill key={r} label={r} tone="neutral" />
                ))}
              </dd>
            </div>
          </dl>
        )}
      </section>

      {/* C. AI / LLM Provider Configuration */}
      <section className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--sx-border-subtle)] pb-3">
          <div>
            <h2 className="font-editorial text-base text-[var(--sx-text)]">C. AI / LLM Provider Configuration</h2>
            <p className="text-xs text-[var(--sx-muted)]">
              Read-only server environment status. API keys are never exposed and live API probes are not initiated.
            </p>
          </div>
          {llm && <StatusPill label={llm.status} tone={providerStatusTone} />}
        </div>
        {llm && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
                <div className="text-[var(--sx-muted)]">Active Provider</div>
                <div className="mt-1 font-mono-tech font-medium text-[var(--sx-text)]">{llm.active_provider}</div>
              </div>
              <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
                <div className="text-[var(--sx-muted)]">Offline Deterministic Mode</div>
                <div className="mt-1 font-medium text-[var(--sx-text)]">
                  {llm.offline_deterministic_mode ? "Active (Explicitly Selected)" : "Inactive"}
                </div>
              </div>
              <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
                <div className="text-[var(--sx-muted)]">Silent Fallback Policy</div>
                <div className="mt-1 font-medium text-[var(--sx-text)]">
                  {llm.silent_fallback_disabled ? "Disabled (Explicit Errors)" : "Unknown"}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="rounded border border-[var(--sx-border-subtle)] p-3 flex items-center justify-between">
                <div>
                  <div className="font-medium text-[var(--sx-text)]">Gemini (`GEMINI_API_KEY`)</div>
                  <div className="text-[var(--sx-muted)] font-mono-tech text-[11px]">
                    Model: {llm.gemini_model || "gemini-2.5-flash (default)"}
                  </div>
                </div>
                <StatusPill
                  label={llm.gemini_configured ? "Configured (Untested)" : "Not Configured"}
                  tone={llm.gemini_configured ? "medium" : "neutral"}
                />
              </div>
              <div className="rounded border border-[var(--sx-border-subtle)] p-3 flex items-center justify-between">
                <div>
                  <div className="font-medium text-[var(--sx-text)]">OpenAI-Compatible</div>
                  <div className="text-[var(--sx-muted)] font-mono-tech text-[11px]">
                    Model: {llm.openai_compatible_model || "Not set"}
                  </div>
                </div>
                <StatusPill
                  label={llm.openai_compatible_configured ? "Configured (Untested)" : "Not Configured"}
                  tone={llm.openai_compatible_configured ? "medium" : "neutral"}
                />
              </div>
            </div>

            {llm.configuration_error && (
              <ErrorState title="Provider Configuration Error" message={llm.configuration_error} />
            )}
          </div>
        )}
      </section>

      {/* D. Database & System Health */}
      <section className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--sx-border-subtle)] pb-3">
          <div>
            <h2 className="font-editorial text-base text-[var(--sx-text)]">D. Database &amp; System Health</h2>
            <p className="text-xs text-[var(--sx-muted)]">Live health check from `/api/v1/health` and `/api/v1/health/system-info`.</p>
          </div>
          <StatusPill
            label={health?.status === "healthy" ? "Healthy" : health?.status || "Unknown"}
            tone={health?.status === "healthy" ? "low" : "critical"}
          />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
            <div className="text-[var(--sx-muted)]">Database Connectivity</div>
            <div className="mt-1 font-medium text-[var(--sx-text)]">{health?.database || "N/A"}</div>
          </div>
          <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
            <div className="text-[var(--sx-muted)]">Database Type</div>
            <div className="mt-1 font-mono-tech text-[var(--sx-text)]">{sysInfo?.database.type || "N/A"}</div>
          </div>
          <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3">
            <div className="text-[var(--sx-muted)]">API Service</div>
            <div className="mt-1 font-mono-tech text-[var(--sx-text)]">
              {health?.service || "SentinelX"} v{health?.version || "0.1.0"}
            </div>
          </div>
        </div>
      </section>

      {/* E. User & Role Management */}
      <section className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--sx-border-subtle)] pb-3">
          <div>
            <h2 className="font-editorial text-base text-[var(--sx-text)]">E. User &amp; Role Visibility</h2>
            <p className="text-xs text-[var(--sx-muted)]">
              Current authenticated identity and read-only RBAC directory (no unsupported mutation controls).
            </p>
          </div>
          <StatusPill label={isAdmin ? "Admin View" : "Standard User View"} tone="neutral" />
        </div>

        {user && (
          <div className="rounded border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="font-medium text-[var(--sx-text)]">
                Signed in as {user.username} ({user.email})
              </div>
              <div className="text-[var(--sx-muted)] font-mono-tech text-[11px] mt-0.5">User ID: {user.id}</div>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {user.roles.map((r) => (
                <StatusPill key={r} label={r} tone="accent" />
              ))}
            </div>
          </div>
        )}

        {!isAdmin ? (
          <div className="rounded border border-[var(--sx-border-subtle)] p-3 text-[var(--sx-muted)]">
            Full user directory requires the <span className="font-mono-tech text-[var(--sx-text)]">admin</span> role.
            User creation and role reassignment endpoints are not exposed in the current backend API.
          </div>
        ) : usersLoading ? (
          <LoadingState message="Loading registered users..." />
        ) : usersError ? (
          <ErrorState
            title="Unable to load user directory"
            message={usersError instanceof Error ? usersError.message : "Failed to fetch /auth/users"}
          />
        ) : (
          <div className="space-y-4">
            <DataTable
              rowKey={(u) => u.id}
              rows={usersData?.users || []}
              columns={[
                {
                  key: "username",
                  header: "Username",
                  render: (u) => <span className="font-medium text-[var(--sx-text)]">{u.username}</span>,
                },
                {
                  key: "email",
                  header: "Email",
                  render: (u) => <span className="font-mono-tech text-[11px]">{u.email}</span>,
                },
                {
                  key: "roles",
                  header: "Roles",
                  render: (u) => (
                    <div className="flex flex-wrap gap-1">
                      {u.roles.map((r) => (
                        <StatusPill key={r} label={r} tone="accent" />
                      ))}
                    </div>
                  ),
                },
                {
                  key: "status",
                  header: "Account Status",
                  render: (u) => (
                    <StatusPill label={u.is_active ? "Active" : "Disabled"} tone={u.is_active ? "low" : "critical"} />
                  ),
                },
                {
                  key: "created_at",
                  header: "Created",
                  render: (u) => (
                    <span className="font-mono-tech text-[11px] text-[var(--sx-muted)]">
                      {new Date(u.created_at).toLocaleDateString()}
                    </span>
                  ),
                },
              ]}
            />

            {usersData?.roles && usersData.roles.length > 0 && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {usersData.roles.map((role) => (
                  <div key={role.name} className="rounded border border-[var(--sx-border-subtle)] p-2.5">
                    <div className="font-mono-tech font-medium text-[var(--sx-text)]">{role.name}</div>
                    <div className="text-[var(--sx-muted)] mt-0.5">{role.description || "No description"}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
