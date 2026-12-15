# Valet dashboard

Vite + React + TypeScript. Plain CSS modules, no UI framework.

```sh
npm install
npm run dev        # http://localhost:5173, mock API (fake data, no network)
npm run build      # typecheck + production build into dist/
npm run preview    # serve dist/ with the production CSP applied
```

Config (see `.env.example`): `VITE_USE_MOCK` (default `true`) and `VITE_API_URL`.
The production build injects a strict CSP `<meta>`; the dev server does not,
because hot reload needs inline scripts. Check CSP-sensitive changes with
`npm run preview`, not `npm run dev`.

Layout: `src/api` (types, mock adapter, HTTP adapter), `src/pages` (one per
screen), `src/components` (kit, shell, toast, passkey step-up), `src/lib`.
Deployment is described in section 12 of `../PLAN.md`.
