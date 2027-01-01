// Tiny hash router. GitHub Pages cannot rewrite unknown paths to index.html,
// so hash routes (#/secrets, #/audit?secret=GITHUB_TOKEN) are the dependable
// choice for a static SPA.
//
// In-app navigation uses history.pushState with an { idx } counter, so the UI
// can tell whether "Back" has an in-app screen to return to. A page opened
// directly (deep link, refresh) has idx 0, and Back then falls back to Home.

import { useEffect, useState } from "react";
import { HAS_APPROVALS } from "../api";

export type RouteId = "overview" | "secrets" | "clients" | "approvals" | "audit";
const ALL: RouteId[] = ["overview", "secrets", "clients", "approvals", "audit"];
export const ROUTES = ALL.filter((id) => id !== "approvals" || HAS_APPROVALS);

const NAV_EVENT = "valet:nav";

function hashParts(): [string, string] {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const i = raw.indexOf("?");
  return i < 0 ? [raw, ""] : [raw.slice(0, i), raw.slice(i + 1)];
}

function parse(): RouteId {
  const id = hashParts()[0].split("/")[0] as RouteId;
  return ROUTES.includes(id) ? id : "overview";
}

function currentIdx(): number {
  const st = window.history.state as { idx?: unknown } | null;
  return typeof st?.idx === "number" ? st.idx : 0;
}

export function navigate(id: RouteId, params?: Record<string, string>, opts?: { replace?: boolean }) {
  const qs = new URLSearchParams(Object.entries(params ?? {}).filter(([, v]) => v)).toString();
  const hash = `#/${id}${qs ? `?${qs}` : ""}`;
  if (window.location.hash === hash) return;
  if (opts?.replace) window.history.replaceState({ idx: currentIdx() }, "", hash);
  else window.history.pushState({ idx: currentIdx() + 1 }, "", hash);
  window.dispatchEvent(new Event(NAV_EVENT));
}

function useNavSignal(): number {
  const [n, setN] = useState(0);
  useEffect(() => {
    const on = () => setN((x) => x + 1);
    window.addEventListener("hashchange", on);
    window.addEventListener("popstate", on);
    window.addEventListener(NAV_EVENT, on);
    return () => {
      window.removeEventListener("hashchange", on);
      window.removeEventListener("popstate", on);
      window.removeEventListener(NAV_EVENT, on);
    };
  }, []);
  return n;
}

export function useRoute(): { route: RouteId; canGoBack: boolean } {
  useNavSignal();
  return { route: parse(), canGoBack: currentIdx() > 0 };
}

/** Query params of the current hash route, e.g. #/audit?secret=X */
export function useHashParams(): URLSearchParams {
  useNavSignal();
  return new URLSearchParams(hashParts()[1]);
}

export function goBack(canGoBack: boolean) {
  if (canGoBack) window.history.back();
  else navigate("overview");
}
