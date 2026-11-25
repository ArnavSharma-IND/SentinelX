import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "./hooks/useAuth";
import { DashboardLayout } from "./layouts/DashboardLayout";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { IngestionPage } from "./pages/IngestionPage";
import { LogExplorerPage } from "./pages/LogExplorerPage";
import { DualChannelPage, ProvenancePage } from "./pages/ProvenanceAndDualChannelPages";
import { CorrelationPage, ThreatDetectionPage } from "./pages/DetectionAndCorrelationPages";
import {
  AdversarialTestingPage,
  EvidenceExplorerPage,
  InvestigationPage,
} from "./pages/AdversarialAndInvestigationPages";
import {
  AuditLogsPage,
  ExperimentManagerPage,
  ModelRegistryPage,
  ResearchLabPage,
  SettingsPage,
} from "./pages/ResearchAndAdminPages";

const queryClient = new QueryClient();

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="p-8 text-sm text-slate-500">Checking session...</div>;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <DashboardLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<OverviewPage />} />
              <Route path="logs" element={<LogExplorerPage />} />
              <Route path="ingestion" element={<IngestionPage />} />
              <Route path="provenance" element={<ProvenancePage />} />
              <Route path="dual-channel" element={<DualChannelPage />} />
              <Route path="detection" element={<ThreatDetectionPage />} />
              <Route path="correlation" element={<CorrelationPage />} />
              <Route path="adversarial" element={<AdversarialTestingPage />} />
              <Route path="investigations" element={<InvestigationPage />} />
              <Route path="evidence" element={<EvidenceExplorerPage />} />
              <Route path="research" element={<ResearchLabPage />} />
              <Route path="experiments" element={<ExperimentManagerPage />} />
              <Route path="models" element={<ModelRegistryPage />} />
              <Route path="audit" element={<AuditLogsPage />} />
              <Route path="settings" element={<SettingsPage />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
