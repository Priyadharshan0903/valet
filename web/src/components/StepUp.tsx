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

type Prompt = { reason: string; resolve: (ok: boolean) => void };
type StepUp = (reason: string) => Promise<boolean>;
const Ctx = createContext<StepUp>(async () => false);
export const useStepUp = () => useContext(Ctx);

export function StepUpProvider({ children }: { children: ReactNode }) {
  const lastOk = useRef(0);
  const [pending, setPending] = useState<Prompt | null>(null);
  const open = useRef<Prompt | null>(null); // the same, for a check that ends later
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [first, setFirst] = useState<"needed" | "added">();

  const show = (prompt: Prompt | null) => {
    open.current = prompt;
    setPending(prompt);
    setBusy(false);
  };

  const stepUp = useCallback<StepUp>((reason) => {
    if (Date.now() - lastOk.current < FRESH_MS) return Promise.resolve(true);
    setError(undefined);
    setFirst(undefined);
    return new Promise<boolean>((resolve) => show({ reason, resolve }));
  }, []);

  const value = useMemo(() => stepUp, [stepUp]);

  const finish = (ok: boolean) => {
    pending?.resolve(ok);
    show(null);
  };

  async function check() {
    setBusy(true);
    setError(undefined);
    const started = Date.now();
    const mine = open.current; // the owner may cancel it and open another one
    try {
      await api.checkPasskey();
      lastOk.current = started;
      if (open.current === mine) finish(true);
    } catch (e) {
      if (open.current !== mine) return;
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
