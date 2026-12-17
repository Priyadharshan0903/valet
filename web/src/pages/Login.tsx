import { useState } from "react";
import { IS_MOCK } from "../api";
import { Logo, ThemeToggle } from "../components/Shell";
import { KeyCut } from "../components/KeyCut";
import { Button } from "../components/ui";
import s from "./Login.module.css";

export function Login({ onLogin, error }: { onLogin: () => Promise<void>; error?: string }) {
  const [busy, setBusy] = useState(false);
  return (
    <div className={s.page}>
      <div className={s.theme}><ThemeToggle /></div>
      <div className={s.card} data-shimmer>
        <KeyCut seed="valet" className={s.cut} />
        <Logo />
        <h1>Sign in to Valet</h1>
        <p>Agents use your keys without ever seeing them. Only the owner can manage access.</p>
        <Button
          variant="primary"
          busy={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await onLogin();
            } finally {
              setBusy(false);
            }
          }}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden>
            <path d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.37-3.88-1.37-.52-1.33-1.28-1.69-1.28-1.69-1.04-.71.08-.7.08-.7 1.15.08 1.76 1.18 1.76 1.18 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.28 1.18-3.09-.12-.29-.51-1.46.11-3.05 0 0 .97-.31 3.16 1.18a10.9 10.9 0 0 1 5.75 0c2.19-1.49 3.16-1.18 3.16-1.18.63 1.59.23 2.76.11 3.05.74.81 1.18 1.83 1.18 3.09 0 4.42-2.69 5.39-5.25 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .5Z" />
          </svg>
          Continue with GitHub
        </Button>
        {error && <p role="alert" className={s.err}>{error}</p>}
        {IS_MOCK && <p className={s.note}>Mock mode: signing in uses fake data, no network calls.</p>}
      </div>
    </div>
  );
}
