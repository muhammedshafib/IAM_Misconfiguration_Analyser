import { useState } from "react";
import Sidebar from "./components/Sidebar";
import Topbar from "./components/Topbar";
import Dashboard from "./pages/Dashboard";
import LoginPage from "./pages/LoginPage";
import { AuthProvider, useAuth } from "./auth/AuthContext";

const PAGE_TITLES = {
  dashboard: "Overview",
  findings: "Security Findings",
  "attack-paths": "Attack Path Analysis",
  scan: "IAM Scanner",
  settings: "Settings",
};

function AppShell() {
  const { user, loading } = useAuth();
  const [activePage, setActivePage] = useState("dashboard");

  if (loading) {
    return <div className="login-screen" />;
  }

  // Not signed in: nothing from the dashboard is rendered.
  if (!user) {
    return <LoginPage />;
  }

  return (
    <div className="app-layout">
      <Sidebar
        activePage={activePage}
        setActivePage={setActivePage}
      />

      <main className="main-area">
        <Topbar
          title={PAGE_TITLES[activePage]}
          scanStatus="API workspace"
        />

        <Dashboard activePage={activePage} />
      </main>
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}
