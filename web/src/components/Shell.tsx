import { useEffect, useState, type ReactNode } from "react";
import { api, IS_MOCK, type Session } from "../api";
import { ROUTES, navigate, type RouteId } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import { Button } from "./ui";
import s from "./Shell.module.css";

const NAV: Record<RouteId, { label: string; icon: string }> = {
  secrets: { label: "Secrets", icon: "M12 2a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5Zm-3 8V7a3 3 0 1 1 6 0v3H9Z" },
  clients: { label: "Clients", icon: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm0 2c-3.3 0-8 1.7-8 5v1h16v-1c0-3.3-4.7-5-8-5Z" },
  approvals: { label: "Approvals", icon: "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4L9 16.2Z" },
  audit: { label: "Audit log", icon: "M4 5h16v2H4V5Zm0 6h16v2H4v-2Zm0 6h10v2H4v-2Z" },
};

type Theme = "light" | "dark";

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem("valet.theme");
    if (saved === "light" || saved === "dark") return saved;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("valet.theme", theme);
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "dark" ? "light" : "dark"))];
}

export function Logo() {
  return (
    <span className={s.logo}>
      <svg width="22" height="22" viewBox="0 0 32 32" aria-hidden>
        <rect width="32" height="32" rx="8" fill="currentColor" />
        <path d="M9 10l7 13 7-13" stroke="var(--bg)" strokeWidth="3" fill="none" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      Valet
    </span>
  );
}

export function ThemeToggle() {
  const [theme, toggle] = useTheme();
  return (
    <Button variant="ghost" size="sm" onClick={toggle} aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
      {theme === "dark" ? "Light" : "Dark"}
    </Button>
  );
}

export function Shell({
  route,
  session,
  onLogout,
  children,
}: {
  route: RouteId;
  session: Session;
  onLogout: () => void;
  children: ReactNode;
}) {
  const pending = useAsync(() => api.listApprovals(), [route]);
  const pendingCount = pending.data?.filter((a) => a.status === "pending").length ?? 0;

  return (
    <div className={s.app}>
      <a className={s.skip} href="#main">Skip to content</a>
      <aside className={s.side}>
        <div className={s.brand}><Logo /></div>
        <nav aria-label="Main">
          {ROUTES.map((id) => (
            <a
              key={id}
              href={`#/${id}`}
              className={`${s.link} ${route === id ? s.active : ""}`}
              aria-current={route === id ? "page" : undefined}
              onClick={(e) => (e.preventDefault(), navigate(id))}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden>
                <path d={NAV[id].icon} />
              </svg>
              {NAV[id].label}
              {id === "approvals" && pendingCount > 0 && <span className={s.count}>{pendingCount}</span>}
            </a>
          ))}
        </nav>
        <div className={s.sideFoot}>
          {IS_MOCK && <span className={s.mock}>Mock data</span>}
          <div className={s.user}>
            <span className={s.avatar} aria-hidden>{session.github_login.slice(0, 1).toUpperCase()}</span>
            <span className={s.login}>{session.github_login}</span>
          </div>
          <div className={s.footBtns}>
            <ThemeToggle />
            <Button variant="ghost" size="sm" onClick={onLogout}>Sign out</Button>
          </div>
        </div>
      </aside>
      <main id="main" className={s.main}>
        <div className={s.content}>{children}</div>
      </main>
    </div>
  );
}
