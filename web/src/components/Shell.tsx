import { useEffect, useState, type ReactNode } from "react";
import { api, IS_MOCK, type Session } from "../api";
import { ROUTES, goBack, navigate, type RouteId } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import { Button } from "./ui";
import s from "./Shell.module.css";

const NAV: Record<RouteId, { label: string; icon: string }> = {
  overview: { label: "Home", icon: "M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1v-9z" },
  secrets: { label: "Secrets", icon: "M10.5 13.5 20 4M16 8l3 3M7 21a4 4 0 1 1 0-8 4 4 0 0 1 0 8z" },
  clients: { label: "Clients", icon: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 3.6-6 8-6s8 2 8 6" },
  approvals: { label: "Approvals", icon: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3zM9 12l2 2 4-4" },
  audit: { label: "Audit log", icon: "M4 6h16M4 12h16M4 18h10" },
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

function Icon({ d, size = 18 }: { d: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={d} />
    </svg>
  );
}

/** Round gradient avatar. Hue is derived from the name: teal-blue fading to violet. */
export function Avatar({ name, size = 32 }: { name: string; size?: number }) {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const from = 188 + (h % 22);
  const to = from + 70;
  return (
    <span
      className={s.avatar}
      aria-hidden
      style={{
        width: size,
        height: size,
        fontSize: Math.round(size * 0.42),
        background: `linear-gradient(140deg, hsl(${from} 68% 56%) 0%, hsl(${to} 72% 40%) 100%)`,
      }}
    >
      {name.slice(0, 1).toUpperCase()}
    </span>
  );
}

export function LogoMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <rect width="32" height="32" rx="7" fill="var(--brand)" />
      <path d="M8 9l8 15 8-15" stroke="#fff" strokeWidth="3.2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="16" cy="9.5" r="2.4" fill="#fff" />
    </svg>
  );
}

export function Logo() {
  return (
    <span className={s.logo}>
      <LogoMark />
      Valet
    </span>
  );
}

export function ThemeToggle() {
  const [theme, toggle] = useTheme();
  const to = theme === "dark" ? "light" : "dark";
  return (
    <Button variant="ghost" size="sm" className={s.iconOnly} onClick={toggle} aria-label={`Switch to ${to} theme`} title={`Switch to ${to} theme`}>
      <Icon size={16} d={theme === "dark" ? "M12 4V2m0 20v-2M4 12H2m20 0h-2M5.6 5.6 4.2 4.2m15.6 15.6-1.4-1.4M5.6 18.4l-1.4 1.4M19.8 4.2l-1.4 1.4M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10z" : "M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"} />
    </Button>
  );
}

export function Shell({
  route,
  canGoBack,
  session,
  onLogout,
  children,
}: {
  route: RouteId;
  canGoBack: boolean;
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
        <div className={s.brand}>
          <Logo />
          <span className={s.env}>{IS_MOCK ? "MOCK" : "LIVE"}</span>
        </div>
        <nav aria-label="Main">
          {ROUTES.map((id) => (
            <a
              key={id}
              href={`#/${id}`}
              className={`${s.link} ${route === id ? s.active : ""}`}
              aria-current={route === id ? "page" : undefined}
              onClick={(e) => (e.preventDefault(), navigate(id))}
            >
              <Icon d={NAV[id].icon} />
              {NAV[id].label}
              {id === "approvals" && pendingCount > 0 && <span className={s.count}>{pendingCount}</span>}
            </a>
          ))}
        </nav>
        <div className={s.sideFoot}>
          <Avatar name={session.github_login} />
          <span className={s.who}>
            <span className={s.login}>{session.github_login}</span>
            <span className={s.role}>owner</span>
          </span>
          <ThemeToggle />
          <Button variant="ghost" size="sm" className={s.iconOnly} onClick={onLogout} aria-label="Sign out" title="Sign out">
            <Icon size={16} d="M9 21H5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h4M16 17l5-5-5-5M21 12H9" />
          </Button>
        </div>
      </aside>
      <main id="main" className={s.main}>
        <div key={route} className={s.content}>
          {route !== "overview" && (
            <button type="button" className={s.back} onClick={() => goBack(canGoBack)}
              title={canGoBack ? "Back (Alt + Left)" : "Back to Home"}>
              <Icon size={16} d="M19 12H5M11 18l-6-6 6-6" />
              {canGoBack ? "Back" : "Home"}
            </button>
          )}
          {children}
        </div>
      </main>
    </div>
  );
}
