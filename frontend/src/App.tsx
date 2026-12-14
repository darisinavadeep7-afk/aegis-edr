import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "@/components/ProtectedRoute";
import { SocLayout } from "@/components/layout/SocLayout";
import { AuthProvider } from "@/lib/auth-context";
import { AIAssistantPage } from "@/pages/AIAssistantPage";
import { AlertsPage } from "@/pages/AlertsPage";
import { DetectionsPage } from "@/pages/DetectionsPage";
import { EndpointDetailsPage } from "@/pages/EndpointDetailsPage";
import { EndpointsPage } from "@/pages/EndpointsPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { IntegrationsPage } from "@/pages/IntegrationsPage";
import { LoginPage } from "@/pages/LoginPage";
import { MalwarePage } from "@/pages/MalwarePage";
import { MitreAttackPage } from "@/pages/MitreAttackPage";
import { NetworkSecurityPage } from "@/pages/NetworkSecurityPage";
import { OrganizationsPage } from "@/pages/OrganizationsPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { RansomwarePage } from "@/pages/RansomwarePage";
import { ReportsPage } from "@/pages/ReportsPage";
import { ResponseCenterPage } from "@/pages/ResponseCenterPage";
import { SecurityEventsPage } from "@/pages/SecurityEventsPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { ThreatHuntingPage } from "@/pages/ThreatHuntingPage";
import { ThreatIntelPage } from "@/pages/ThreatIntelPage";
import { UsersPage } from "@/pages/UsersPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<ProtectedRoute />}>
              <Route element={<SocLayout />}>
                <Route path="/" element={<OverviewPage />} />
                <Route path="/users" element={<UsersPage />} />
                <Route path="/organizations" element={<OrganizationsPage />} />
                <Route path="/settings" element={<SettingsPage />} />

                <Route path="/endpoints" element={<EndpointsPage />} />
                <Route path="/endpoints/:endpointId" element={<EndpointDetailsPage />} />
                <Route path="/endpoint-details" element={<EndpointDetailsPage />} />
                <Route path="/events" element={<SecurityEventsPage />} />
                <Route path="/detections" element={<DetectionsPage />} />
                <Route path="/alerts" element={<AlertsPage />} />
                <Route path="/incidents" element={<IncidentsPage />} />
                <Route path="/hunting" element={<ThreatHuntingPage />} />
                <Route path="/ai-assistant" element={<AIAssistantPage />} />
                <Route path="/malware" element={<MalwarePage />} />
                <Route path="/ransomware" element={<RansomwarePage />} />
                <Route path="/network" element={<NetworkSecurityPage />} />
                <Route path="/threat-intel" element={<ThreatIntelPage />} />
                <Route path="/mitre" element={<MitreAttackPage />} />
                <Route path="/response" element={<ResponseCenterPage />} />
                <Route path="/reports" element={<ReportsPage />} />
                <Route path="/integrations" element={<IntegrationsPage />} />
              </Route>
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
