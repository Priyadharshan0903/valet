// Passkey step-up gate (PLAN.md D4, H2). Routes marked [passkey] need a passkey
// check from the last 5 minutes. Components call `await stepUp("reason")` before
// the API call; it resolves true once the check is done. The server decides
// (internal/login/passkey.go), this gate only asks in time.

import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError, IS_MOCK } from "../api";
import { AddPasskey } from "./Passkeys";
import { Button, Modal, Notice } from "./ui";

// A little shorter than the server's 5 minutes, so we ask before it refuses.
const FRESH_MS = 4.5 * 60_000;

type StepUp = (reason: string) => Promise<boolean>;
const Ctx = createContext<StepUp>(async () => false);
export const useStepUp = () => useContext(Ctx);

export function StepUpProvider({ children }: { children: ReactNode }) {
  const lastOk = useRef(0);
  const [pending, setPending] = useState<{ reason: string; resolve: (ok: boolean) => void } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [first, setFirst] = useState<"needed" | "added">();

  const stepUp = useCallback<StepUp>((reason) => {
    if (Date.now() - lastOk.current < FRESH_MS) return Promise.resolve(true);
    setError(undefined);
    setFirst(undefined);
    return new Promise<boolean>((resolve) => setPending({ reason, resolve }));
  }, []);

  const value = useMemo(() => stepUp, [stepUp]);

  const finish = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
    setBusy(false);
  };

  async function check() {
    setBusy(true);
    setError(undefined);
    const started = Date.now();
    try {
      await api.checkPasskey();
      lastOk.current = started;
      finish(true);
    } catch (e) {
      setBusy(false);
      if (e instanceof ApiError && e.code === "no_passkey") setFirst("needed");
      else setError(e instanceof Error ? e.message : "Passkey check failed.");
    }
  }

  return (
    <Ctx.Provider value={value}>
      {children}
      {pending && first === "needed" && (
        <AddPasskey first onClose={() => finish(false)} onAdded={() => setFirst("added")} />
      )}
      {pending && first !== "needed" && (
        <Modal
          title="Confirm with your passkey"
          description={pending.reason}
          onClose={() => finish(false)}
          footer={
            <>
              <Button onClick={() => finish(false)}>Cancel</Button>
              <Button variant="primary" busy={busy} onClick={check}>Use passkey</Button>
            </>
          }
        >
          <Notice>
            {first === "added" ? "Your passkey is added. Use it now to go on. " : "Sensitive changes need a recent passkey check. "}
            It stays valid for 5 minutes.
            {IS_MOCK ? " (Mock mode: no real passkey prompt.)" : ""}
          </Notice>
          {error && <p role="alert" style={{ color: "var(--bad)" }}>{error}</p>}
        </Modal>
      )}
    </Ctx.Provider>
  );
}
