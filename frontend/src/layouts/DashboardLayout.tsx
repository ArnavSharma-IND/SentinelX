import { Link, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Database,
  FileSearch,
  FlaskConical,
  GitFork,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Microscope,
  ScrollText,
  Settings,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/logs", label: "Log Explorer", icon: ScrollText },
  { to: "/ingestion", label: "Data Ingestion", icon: Upload },
  { to: "/provenance", label: "Provenance Analysis", icon: ShieldCheck },
  { to: "/dual-channel", label: "Dual-Channel Inspector", icon: Layers },
  { to: "/detection", label: "Threat Detection", icon: Activity },
  { to: "/correlation", label: "Event Correlation", icon: GitFork },
  { to: "/adversarial", label: "Adversarial Testing", icon: AlertTriangle },
  { to: "/investigations", label: "AI Investigation", icon: Sparkles },
  { to: "/evidence", label: "Evidence Explorer", icon: FileSearch },
  { to: "/research", label: "Research Lab", icon: Microscope },
  { to: "/experiments", label: "Experiment Manager", icon: FlaskConical },
  { to: "/models", label: "Model Registry", icon: Database },
  { to: "/audit", label: "Audit Logs", icon: Lock },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function DashboardLayout() {
  const location = useLocation();
  const { user, logout } = useAuth();

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      <aside className="w-64 shrink-0 border-r border-slate-200 bg-white flex flex-col">
        <div className="px-5 py-4 border-b border-slate-200">
          <div className="text-sm font-semibold tracking-tight text-slate-900">SentinelX</div>
          <div className="text-xs text-slate-500">Provenance-Aware Log AI</div>
        </div>
        <nav className="flex-1 overflow-y-auto p-3 space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = location.pathname === item.to;
            return (
              <Link
                key={item.to}
                to={item.to}
                className={`flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors ${
                  active
                    ? "bg-slate-900 text-white"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>
        <div className="p-3 border-t border-slate-200 flex items-center justify-between text-xs">
          <div className="truncate">
            <div className="font-medium text-slate-800 truncate">{user?.username}</div>
            <div className="text-slate-500 truncate">{user?.roles.join(", ")}</div>
          </div>
          <button
            onClick={() => void logout()}
            title="Sign out"
            className="p-1.5 rounded hover:bg-slate-100 text-slate-600"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </aside>
      <main className="flex-1 overflow-y-auto p-6">
        <Outlet />
      </main>
    </div>
  );
}
