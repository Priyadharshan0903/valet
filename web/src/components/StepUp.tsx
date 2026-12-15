// Passkey step-up gate (PLAN.md D4, H2). Routes marked [passkey] need a fresh
// WebAuthn assertion (<= 5 min old). Components call `await stepUp("reason")`
// before the API call; it resolves true when the assertion is fresh.
//
// MOCK: the assertion is simulated. Phase 8 swaps `assert()` for
// navigator.credentials.get() using a challenge from the Go API; the server
// still enforces freshness, this gate is only UX.

import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { IS_MOCK } from "../api";
import { Button, Modal, Notice } from "./ui";

const FRESH_MS = 5 * 60_000;

type StepUp = (reason: string) => Promise<boolean>;
const Ctx = createContext<StepUp>(async () => false);
export const useStepUp = () => useContext(Ctx);

async function assert(): Promise<void> {
  if (IS_MOCK) {
    await new Promise((r) => setTimeout(r, 600));
    return;
  }
  throw new Error("Passkey assertion is not implemented yet (phase 8).");
}

export function StepUpProvider({ children }: { children: ReactNode }) {
  const lastOk = useRef(0);
  const [pending, setPending] = useState<{ reason: string; resolve: (ok: boolean) => void } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const stepUp = useCallback<StepUp>((reason) => {
    if (Date.now() - lastOk.current < FRESH_MS) return Promise.resolve(true);
    setError(undefined);
    return new Promise<boolean>((resolve) => setPending({ reason, resolve }));
  }, []);

  const value = useMemo(() => stepUp, [stepUp]);

  const finish = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
    setBusy(false);
  };

  return (
    <Ctx.Provider value={value}>
      {children}
      {pending && (
        <Modal
          title="Confirm with your passkey"
          description={pending.reason}
          onClose={() => finish(false)}
          footer={
            <>
              <Button onClick={() => finish(false)}>Cancel</Button>
              <Button
                variant="primary"
                busy={busy}
                onClick={async () => {
                  setBusy(true);
                  setError(undefined);
                  try {
                    await assert();
                    lastOk.current = Date.now();
                    finish(true);
                  } catch (e) {
                    setBusy(false);
                    setError(e instanceof Error ? e.message : "Passkey check failed.");
                  }
                }}
              >
                Use passkey
              </Button>
            </>
          }
        >
          <Notice>
            Sensitive changes need a recent passkey check. It stays valid for 5 minutes.
            {IS_MOCK ? " (Mock mode: no real WebAuthn prompt.)" : ""}
          </Notice>
          {error && <p role="alert" style={{ color: "var(--bad)" }}>{error}</p>}
        </Modal>
      )}
    </Ctx.Provider>
  );
}
