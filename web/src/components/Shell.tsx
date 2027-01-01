import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { api, IS_MOCK, type Session } from "../api";
import { goBack, navigate, type RouteId } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import { PasskeysModal } from "./Passkeys";
import { useToast } from "./Toast";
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

const SECTIONS: Array<{ label?: string; routes: RouteId[] }> = [
  { routes: ["overview"] },
  { label: "Access", routes: ["secrets", "clients", "approvals"] },
  { label: "Monitoring", routes: ["audit"] },
];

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

// The brace key: the key's bow is the placeholder {•}, on a glossy black tile.
// Same drawing as public/favicon.svg; keep the two in step.
export function LogoMark({ size = 24 }: { size?: number }) {
  // Gradient ids must be unique per instance (the logo shows on several screens).
  const id = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const bg = `${id}-bg`, gloss = `${id}-gloss`, ink = `${id}-ink`;
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <defs>
        <linearGradient id={bg} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#3b3b44" />
          <stop offset=".55" stopColor="#151519" />
          <stop offset="1" stopColor="#050506" />
        </linearGradient>
        <linearGradient id={gloss} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#fff" stopOpacity=".26" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
        <linearGradient id={ink} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#fff" />
          <stop offset="1" stopColor="#d4d4dc" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="7.5" fill={`url(#${bg})`} />
      <path d="M1 8a7 7 0 0 1 7-7h16a7 7 0 0 1 7 7v4.6c-7.6 3.6-22.4 3.6-30 0z" fill={`url(#${gloss})`} />
      <rect x=".5" y=".5" width="31" height="31" rx="7" fill="none" stroke="#fff" strokeOpacity=".16" />
      <g transform="translate(16 16) scale(.8) translate(-15.9 -16)">
        <g fill="none" stroke={`url(#${ink})`} strokeWidth="2.7" strokeLinecap="round" strokeLinejoin="round">
          <path d="M8.6 10c-1.8 0-2.4.9-2.4 2.4v1.8c0 1-.6 1.6-1.6 1.8 1 .2 1.6.8 1.6 1.8v1.8c0 1.5.6 2.4 2.4 2.4" />
          <path d="M13.4 10c1.8 0 2.4.9 2.4 2.4v1.8c0 1 .6 1.6 1.6 1.8-1 .2-1.6.8-1.6 1.8v1.8c0 1.5-.6 2.4-2.4 2.4" />
          <path d="M17.4 16H27.2M23.6 16v3.4M26.8 16v2.6" />
        </g>
        <circle cx="11" cy="16" r="2.1" fill={`url(#${ink})`} />
      </g>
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

/* ---------- Get started: three real steps, checked against live data ---------- */

function GetStarted({ route }: { route: RouteId }) {
  const data = useAsync(
    () => Promise.all([api.listSecrets(), api.listClients(), api.listAudit({ limit: 1 })]),
    [route],
  );
  const [open, setOpen] = useState(false);
  const [hidden, setHidden] = useState(() => localStorage.getItem("valet.getStarted") === "hidden");
  if (!data.data || hidden) return null;
  const [secrets, clients, audit] = data.data;
  const steps: Array<{ label: string; done: boolean; go: RouteId }> = [
    { label: "Add a secret", done: secrets.length > 0, go: "secrets" },
    { label: "Create a client for your agent", done: clients.length > 0, go: "clients" },
    { label: "Send a first proxied request", done: audit.items.length > 0, go: "audit" },
  ];
  const done = steps.filter((x) => x.done).length;
  if (done === steps.length) return null;
  const next = steps.find((x) => !x.done)!;
  return (
    <div className={s.start}>
      <button type="button" className={s.startHead} aria-expanded={open} onClick={() => setOpen(!open)}>
        <span>Get started</span>
        <span className={s.startCount}>{done} of {steps.length}</span>
        <Icon size={14} d={open ? "M6 15l6-6 6 6" : "M6 9l6 6 6-6"} />
      </button>
      <div className={s.startBar} aria-hidden>
        {steps.map((x) => <i key={x.label} data-done={x.done || undefined} />)}
      </div>
      {open ? (
        <ul className={s.startList}>
          {steps.map((x) => (
            <li key={x.label} data-done={x.done || undefined}>
              <span className={s.startCheck} aria-hidden>{x.done && <Icon size={11} d="M5 12.5l4.5 4.5L19 7.5" />}</span>
              {x.done ? <span>{x.label}</span> : <a href={`#/${x.go}`} onClick={(e) => (e.preventDefault(), navigate(x.go))}>{x.label}</a>}
            </li>
          ))}
          <li>
            <button type="button" className={s.startHide} onClick={() => (localStorage.setItem("valet.getStarted", "hidden"), setHidden(true))}>
              Hide this checklist
            </button>
          </li>
        </ul>
      ) : (
        <a className={s.startNext} href={`#/${next.go}`} onClick={(e) => (e.preventDefault(), navigate(next.go))}>
          Next: {next.label}
          <Icon size={14} d="M9 6l6 6-6 6" />
        </a>
      )}
    </div>
  );
}

/* ---------- User menu ---------- */

function UserMenu({ login, onLogout }: { login: string; onLogout: () => Promise<void> }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [passkeys, setPasskeys] = useState(false);
  const [theme, toggleTheme] = useTheme();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <div className={s.menuWrap} ref={ref}>
      <button type="button" className={s.userBtn} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Avatar name={login} size={24} />
        <span className={s.login}>{login}</span>
        <Icon size={14} d="M6 9l6 6 6-6" />
      </button>
      {open && (
        <div className={s.menu} role="menu">
          <div className={s.menuHead}>
            <Avatar name={login} size={32} />
            <span>
              <span className={s.login}>{login}</span>
              <span className={s.role}>Owner</span>
            </span>
          </div>
          <button type="button" role="menuitem" onClick={toggleTheme}>
            <Icon size={16} d={theme === "dark" ? "M12 4V2m0 20v-2M4 12H2m20 0h-2M5.6 5.6 4.2 4.2m15.6 15.6-1.4-1.4M5.6 18.4l-1.4 1.4M19.8 4.2l-1.4 1.4M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10z" : "M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"} />
            {theme === "dark" ? "Light theme" : "Dark theme"}
          </button>
          <button type="button" role="menuitem" onClick={() => (setOpen(false), setPasskeys(true))}>
            <Icon size={16} d={NAV.secrets.icon} />
            Passkeys
          </button>
          <button type="button" role="menuitem"
            // Without Valet's yes the session is still open, so the page stays.
            onClick={() => void onLogout().catch(() => toast("Could not sign out. Try again.", "bad"))}>
            <Icon size={16} d="M9 21H5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h4M16 17l5-5-5-5M21 12H9" />
            Sign out
          </button>
        </div>
      )}
      {passkeys && <PasskeysModal onClose={() => setPasskeys(false)} />}
    </div>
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
  onLogout: () => Promise<void>;
  children: ReactNode;
}) {
  const pending = useAsync(() => api.listApprovals(), [route]);
  const pendingCount = pending.data?.filter((a) => a.status === "pending").length ?? 0;
  const main = useRef<HTMLElement>(null);
  useEffect(() => {
    main.current?.scrollTo({ top: 0 });
  }, [route]);

  return (
    <div className={s.app}>
      <a className={s.skip} href="#main">Skip to content</a>
      <div className={s.brand}>
        <Logo />
        <span className={s.env} title={IS_MOCK ? "Fake data, no network calls" : "Connected to the Valet API"}>
          {IS_MOCK ? "Mock" : "Live"}
        </span>
      </div>
      <header className={s.top}>
        <nav className={s.crumbs} aria-label="Breadcrumb">
          {route !== "overview" && (
            <button type="button" className={s.back} onClick={() => goBack(canGoBack)}
              aria-label={canGoBack ? "Back" : "Back to Home"} title={canGoBack ? "Back (Alt + Left)" : "Back to Home"}>
              <Icon size={16} d="M15 18l-6-6 6-6" />
            </button>
          )}
          {route === "overview" ? (
            <span aria-current="page">Home</span>
          ) : (
            <>
              <a href="#/overview" onClick={(e) => (e.preventDefault(), navigate("overview"))}>Home</a>
              <span className={s.sep} aria-hidden>/</span>
              <span aria-current="page">{NAV[route].label}</span>
            </>
          )}
        </nav>
        <div className={s.topEnd}>
          {pendingCount > 0 && route !== "approvals" && (
            <button type="button" className={s.pendingPill} onClick={() => navigate("approvals")}>
              <span className={s.pulse} aria-hidden />
              {pendingCount} waiting for approval
            </button>
          )}
          <UserMenu login={session.github_login} onLogout={onLogout} />
        </div>
      </header>
      <aside className={s.side}>
        <nav aria-label="Main" className={s.nav}>
          {SECTIONS.map((sec, i) => (
            <div key={i} className={s.section}>
              {sec.label && <span className={s.sectionLabel}>{sec.label}</span>}
              {sec.routes.map((id) => (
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
            </div>
          ))}
        </nav>
        <GetStarted route={route} />
      </aside>
      <main id="main" ref={main} className={s.main}>
        <div key={route} className={s.content}>
          {children}
        </div>
      </main>
    </div>
  );
}
