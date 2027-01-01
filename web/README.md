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

## Use a real Valet locally

1. On GitHub, open Settings, Developer settings, OAuth Apps, New OAuth App:
   - Homepage URL: `http://localhost:5173`
   - Authorization callback URL: `http://localhost:8787/auth/github/callback`

   Then generate a client secret.
2. Find your numeric user ID. A name would not do, because names can change hands:

   ```sh
   curl -s https://api.github.com/users/<your name> | grep '"id"'
   ```
3. Start Valet with the login switched on:

   ```sh
   export VALET_DASHBOARD_URL=http://localhost:5173
   export VALET_GITHUB_CLIENT_ID=<client id>
   export VALET_GITHUB_OWNER_ID=<your numeric id>
   read -rs VALET_GITHUB_CLIENT_SECRET && export VALET_GITHUB_CLIENT_SECRET   # paste it, nothing is shown
   make run
   ```
4. In `web/`, start the dashboard against it:

   ```sh
   VITE_USE_MOCK=false VITE_API_URL=http://localhost:8787 npm run dev
   ```

   The first change asks for a code. Get it with `go run ./cmd/valetctl admin passkey-enroll`
   at the top of the repository.

Open `http://localhost:5173`. Both addresses must say `localhost`, because the
browser does not send the session cookie from `localhost` to `127.0.0.1`.

## Change what the dashboard asks for

`src/api/types.ts` is what the dashboard expects, and `src/api/http.ts` makes the
calls. After a change, add an example to `src/api/contract.ts` and run
`npm run contract`. That writes `contract.json`, and `go test ./internal/server`,
run at the top of the repository, checks it against the real API. CI fails if you forget either step.

Layout: `src/api` (types, mock adapter, HTTP adapter), `src/pages` (one per
screen), `src/components` (kit, shell, toast, passkey step-up), `src/lib`.
Deployment is described in section 12 of `../PLAN.md`.
