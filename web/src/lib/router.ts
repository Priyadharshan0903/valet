// Tiny hash router. GitHub Pages cannot rewrite unknown paths to index.html,
// so hash routes (#/secrets) are the dependable choice for a static SPA.

import { useEffect, useState } from "react";

export type RouteId = "overview" | "secrets" | "clients" | "approvals" | "audit";
export const ROUTES: RouteId[] = ["overview", "secrets", "clients", "approvals", "audit"];

function parse(): RouteId {
  const id = window.location.hash.replace(/^#\/?/, "").split(/[/?]/)[0] as RouteId;
  return ROUTES.includes(id) ? id : "overview";
}

export function useRoute(): RouteId {
  const [route, setRoute] = useState<RouteId>(parse);
  useEffect(() => {
    const on = () => setRoute(parse());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

export function navigate(id: RouteId) {
  window.location.hash = `/${id}`;
}
