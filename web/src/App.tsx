import { useCallback, useEffect, useState } from "react";
import { api, type Session } from "./api";
import { Shell } from "./components/Shell";
import { StepUpProvider } from "./components/StepUp";
import { ToastProvider } from "./components/Toast";
import { useRoute } from "./lib/router";
import { ApprovalsPage } from "./pages/Approvals";
import { AuditPage } from "./pages/Audit";
import { ClientsPage } from "./pages/Clients";
import { OverviewPage } from "./pages/Overview";
import { Login } from "./pages/Login";
import { SecretsPage } from "./pages/Secrets";

type Auth = { state: "loading" } | { state: "out"; error?: string } | { state: "in"; session: Session };

export function App() {
  const [auth, setAuth] = useState<Auth>({ state: "loading" });
  const { route, canGoBack } = useRoute();

  useEffect(() => {
    api.getSession().then(
      (s) => setAuth(s ? { state: "in", session: s } : { state: "out" }),
      () => setAuth({ state: "out", error: "Could not reach the Valet API." }),
    );
  }, []);

  const logout = useCallback(async () => {
    await api.logout().catch(() => {});
    setAuth({ state: "out" });
  }, []);

  if (auth.state === "loading") return null;

  if (auth.state === "out") {
    return (
      <Login
        error={auth.error}
        onLogin={async () => {
          try {
            setAuth({ state: "in", session: await api.login() });
          } catch (e) {
            setAuth({ state: "out", error: e instanceof Error ? e.message : "Sign-in failed." });
          }
        }}
      />
    );
  }

  return (
    <ToastProvider>
      <StepUpProvider>
        <Shell route={route} canGoBack={canGoBack} session={auth.session} onLogout={logout}>
          {route === "overview" && <OverviewPage login={auth.session.github_login} />}
          {route === "secrets" && <SecretsPage />}
          {route === "clients" && <ClientsPage />}
          {route === "approvals" && <ApprovalsPage />}
          {route === "audit" && <AuditPage />}
        </Shell>
      </StepUpProvider>
    </ToastProvider>
  );
}
