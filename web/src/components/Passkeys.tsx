import { useState } from "react";
import { api } from "../api";
import { useAsync } from "../lib/useAsync";
import { relTime } from "../lib/validate";
import { useStepUp } from "./StepUp";
import { useToast } from "./Toast";
import { Button, CodeBlock, ErrorState, Field, Modal, T, TableSkeleton, inputClass } from "./ui";

/** Asks for a name, and for the first passkey also the code from valetctl. */
export function AddPasskey({ first, onClose, onAdded }: { first?: boolean; onClose: () => void; onAdded: () => void }) {
  const stepUp = useStepUp();
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function submit() {
    if (first && !code.trim()) return setError("Paste the code that valetctl printed.");
    if (!name.trim()) return setError("Give the passkey a name.");
    setBusy(true);
    setError(undefined);
    try {
      if (!first && !(await stepUp("Add another passkey"))) return;
      await api.addPasskey(name.trim(), first ? code.trim() : undefined);
      onAdded();
    } catch (e) {
      setError(e instanceof Error ? e.message : "The passkey was not added.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={first ? "Add your first passkey" : "Add a passkey"}
      description={first
        ? "Sensitive changes need one. The code shows that it is you, and not someone who got hold of this browser session."
        : "A second one, on your phone or a security key, helps if you lose the first."}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy} onClick={submit}>Add passkey</Button>
        </>
      }
    >
      {first && (
        <>
          <div style={{ marginBottom: 18 }}>
            <CodeBlock label="Run this in your terminal" code="valetctl admin passkey-enroll" />
          </div>
          <Field label="Code" hint="Works once, for 10 minutes.">
            {(id) => <input id={id} className={inputClass} value={code} autoComplete="off" spellCheck={false}
              onChange={(e) => setCode(e.target.value)} />}
          </Field>
        </>
      )}
      <Field label="Passkey name" hint="So you can tell your passkeys apart.">
        {(id) => <input id={id} className={inputClass} value={name} placeholder="Laptop" maxLength={60} autoComplete="off"
          onChange={(e) => setName(e.target.value)} />}
      </Field>
      {error && <p role="alert" style={{ color: "var(--bad)", marginBottom: 12 }}>{error}</p>}
    </Modal>
  );
}

export function PasskeysModal({ onClose }: { onClose: () => void }) {
  const list = useAsync(() => api.listPasskeys());
  const [adding, setAdding] = useState(false);
  const toast = useToast();
  const none = list.data?.length === 0;

  if (adding) {
    return <AddPasskey first={none} onClose={() => setAdding(false)}
      onAdded={() => (setAdding(false), toast("Passkey added"), list.reload())} />;
  }
  return (
    <Modal
      title="Passkeys"
      description="Valet asks for one before a sensitive change."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Close</Button>
          <Button variant="primary" disabled={!list.data} onClick={() => setAdding(true)}>Add a passkey</Button>
        </>
      }
    >
      {list.error ? (
        <ErrorState message={list.error} retry={list.reload} />
      ) : !list.data ? (
        <TableSkeleton rows={1} />
      ) : none ? (
        <p className={T.hint}>You have no passkey yet, so you cannot make sensitive changes here.</p>
      ) : (
        <div className={T.wrap}>
          <table className={T.table}>
            <thead><tr><th>Name</th><th>Added</th><th>Last used</th></tr></thead>
            <tbody>
              {list.data.map((p) => (
                <tr key={p.id}>
                  <td>{p.name}</td>
                  <td className={T.nowrap}>{relTime(p.created_at)}</td>
                  <td className={T.nowrap}>{relTime(p.last_used_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Modal>
  );
}
