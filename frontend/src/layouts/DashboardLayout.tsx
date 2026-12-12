import { useMemo, useState } from "react";
import { Link, Outlet, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Bell,
  ChevronRight,
  Database,
  FileSearch,
  FlaskConical,
  GitFork,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Microscope,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Search,
  Settings,
  ShieldCheck,
  Sparkles,
  Sun,
  Upload,
  X,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { useTheme } from "../hooks/useTheme";
import { SentinelXLogo } from "../components/SentinelXLogo";

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
}

interface NavGroup {
  group: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    group: "OVERVIEW",
    items: [{ to: "/app/overview", label: "Overview", icon: LayoutDashboard }],
  },
  {
    group: "SECURITY OPERATIONS",
    items: [
      { to: "/logs", label: "Log Explorer", icon: ScrollText },
      { to: "/ingestion", label: "Data Ingestion", icon: Upload },
      { to: "/provenance", label: "Provenance Analysis", icon: ShieldCheck },
      { to: "/dual-channel", label: "Dual-Channel Inspector", icon: Layers },
      { to: "/detection", label: "Threat Detection", icon: Activity },
      { to: "/correlation", label: "Event Correlation", icon: GitFork },
    ],
  },
  {
    group: "AI INVESTIGATION",
    items: [
      { to: "/investigations", label: "AI Investigations", icon: Sparkles },
      { to: "/evidence", label: "Evidence Explorer", icon: FileSearch },
      { to: "/adversarial", label: "Adversarial Testing", icon: AlertTriangle },
    ],
  },
  {
    group: "RESEARCH",
    items: [
      { to: "/research", label: "Research Lab", icon: Microscope },
      { to: "/experiments", label: "Experiment Manager", icon: FlaskConical },
      { to: "/models", label: "Model Registry", icon: Database },
    ],
  },
  {
    group: "SYSTEM",
    items: [
      { to: "/audit", label: "Audit Logs", icon: Lock },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export function DashboardLayout() {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [quickQuery, setQuickQuery] = useState("");
  const [notifOpen, setNotifOpen] = useState(false);

  const flatItems = useMemo(() => NAV_GROUPS.flatMap((g) => g.items.map((it) => ({ ...it, group: g.group }))), []);
  const currentRoute = flatItems.find((i) => i.to === location.pathname) || {
    group: "WORKSPACE",
    label: "View",
    to: location.pathname,
  };

  const filteredMatches = useMemo(() => {
    const q = quickQuery.trim().toLowerCase();
    if (!q) return [];
    return flatItems.filter((i) => i.label.toLowerCase().includes(q) || i.group.toLowerCase().includes(q)).slice(0, 6);
  }, [quickQuery, flatItems]);

  const renderNavContent = (isMobile: boolean) => (
    <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-4">
      {NAV_GROUPS.map((grp) => (
        <div key={grp.group}>
          {(!collapsed || isMobile) && (
            <div className="px-2.5 mb-1.5 text-[10px] font-medium tracking-[0.12em] uppercase text-[var(--sx-muted)]">
              {grp.group}
            </div>
          )}
          <div className="space-y-0.5">
            {grp.items.map((item) => {
              const Icon = item.icon;
              const active = location.pathname === item.to;
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  onClick={() => isMobile && setMobileOpen(false)}
                  title={collapsed && !isMobile ? item.label : undefined}
                  className={`flex items-center gap-2.5 px-2.5 py-2 rounded text-xs transition-colors border ${
                    active
                      ? "border-[var(--sx-border)] bg-[var(--sx-accent-soft)] text-[var(--sx-text)] font-medium"
                      : "border-transparent text-[var(--sx-muted)] hover:text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)]"
                  } ${collapsed && !isMobile ? "justify-center" : ""}`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${active ? "text-[var(--sx-accent)]" : ""}`} />
                  {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
                </Link>
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );

  return (
    <div className="min-h-screen w-full max-w-[100vw] overflow-x-hidden flex flex-col bg-[var(--sx-bg)] text-[var(--sx-text)]">
      {/* Global Top Navigation */}
      <header className="sticky top-0 z-30 h-14 border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] px-2.5 sm:px-5 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation menu"
            className="lg:hidden p-1.5 rounded border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)] shrink-0"
          >
            <Menu className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="hidden lg:inline-flex p-1.5 rounded border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)] shrink-0"
          >
            {collapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
          </button>
          <Link to="/app/overview" className="shrink-0">
            <SentinelXLogo size={24} subtitle={undefined} />
          </Link>
        </div>

        {/* Middle: Breadcrumbs */}
        <div className="hidden md:flex items-center gap-1.5 text-xs text-[var(--sx-muted)] truncate">
          <span className="uppercase tracking-[0.08em] text-[10px]">{currentRoute.group}</span>
          <ChevronRight className="w-3.5 h-3.5 shrink-0" />
          <span className="font-medium text-[var(--sx-text)] truncate">{currentRoute.label}</span>
        </div>

        {/* Right: Quick Search, Notifications, Theme Switch, User Profile */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <div className="relative hidden sm:block">
            <Search className="w-3.5 h-3.5 text-[var(--sx-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={quickQuery}
              onChange={(e) => setQuickQuery(e.target.value)}
              placeholder="Jump to module..."
              aria-label="Quick navigation search"
              className="w-44 lg:w-56 pl-8 pr-3 py-1.5 text-xs rounded-full border border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)] text-[var(--sx-text)] placeholder:text-[var(--sx-muted)] focus:outline-none focus:border-[var(--sx-accent)]"
            />
            {filteredMatches.length > 0 && (
              <div className="absolute right-0 mt-1.5 w-60 rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface)] py-1 z-40">
                {filteredMatches.map((m) => (
                  <button
                    key={m.to}
                    type="button"
                    onClick={() => {
                      navigate(m.to);
                      setQuickQuery("");
                    }}
                    className="w-full text-left px-3 py-1.5 text-xs hover:bg-[var(--sx-surface-secondary)] flex items-center justify-between"
                  >
                    <span className="text-[var(--sx-text)]">{m.label}</span>
                    <span className="text-[10px] text-[var(--sx-muted)]">{m.group}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="relative">
            <button
              type="button"
              onClick={() => setNotifOpen((v) => !v)}
              aria-label="Session notifications"
              className="p-2 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)] hover:border-[var(--sx-border)]"
            >
              <Bell className="w-3.5 h-3.5" />
            </button>
            {notifOpen && (
              <div className="absolute right-0 mt-2 w-72 rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface)] p-3 text-xs z-40">
                <div className="font-medium text-[var(--sx-text)]">Workspace Status</div>
                <p className="mt-1 text-[var(--sx-muted)]">
                  Authenticated as <span className="font-mono-tech">{user?.username || "analyst"}</span>. Live push
                  notification stream is not enabled in local SQLite mode.
                </p>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
            title={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
            className="p-2 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)] hover:border-[var(--sx-border)]"
          >
            {theme === "light" ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
          </button>

          <div className="hidden sm:flex items-center gap-2 pl-2 border-l border-[var(--sx-border-subtle)]">
            <div className="text-right leading-tight">
              <div className="text-xs font-medium text-[var(--sx-text)]">{user?.username}</div>
              <div className="text-[10px] text-[var(--sx-muted)]">{user?.roles.join(", ")}</div>
            </div>
            <button
              type="button"
              onClick={() => void logout()}
              title="Sign out"
              aria-label="Sign out"
              className="p-2 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-critical)]"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </header>

      <div className="flex flex-1 min-h-0">
        {/* Desktop Collapsible Sidebar */}
        <aside
          className={`hidden lg:flex flex-col shrink-0 border-r border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] transition-all duration-200 ${
            collapsed ? "w-16" : "w-64"
          }`}
        >
          {renderNavContent(false)}
        </aside>

        {/* Mobile Drawer Navigation */}
        {mobileOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <div className="fixed inset-0 bg-black/40" onClick={() => setMobileOpen(false)} />
            <aside className="relative w-72 max-w-[85vw] h-full bg-[var(--sx-surface)] border-r border-[var(--sx-border)] flex flex-col z-10">
              <div className="h-14 px-4 border-b border-[var(--sx-border-subtle)] flex items-center justify-between">
                <SentinelXLogo size={24} />
                <button
                  type="button"
                  onClick={() => setMobileOpen(false)}
                  aria-label="Close navigation menu"
                  className="p-1.5 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              {renderNavContent(true)}
              <div className="p-3 border-t border-[var(--sx-border-subtle)] flex items-center justify-between text-xs">
                <div className="truncate">
                  <div className="font-medium text-[var(--sx-text)] truncate">{user?.username}</div>
                  <div className="text-[10px] text-[var(--sx-muted)] truncate">{user?.roles.join(", ")}</div>
                </div>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="px-2.5 py-1 rounded border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-critical)]"
                >
                  Sign out
                </button>
              </div>
            </aside>
          </div>
        )}

        {/* Main Content Area */}
        <main className="flex-1 min-w-0 overflow-y-auto p-4 sm:p-6 sx-enter">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
