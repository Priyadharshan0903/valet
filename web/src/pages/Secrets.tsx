import { useState } from "react";
import { api, type Location, type SecretMeta, type SecretPolicy } from "../api";
import { BrandTile } from "../components/BrandIcon";
import { useStepUp } from "../components/StepUp";
import { useToast } from "../components/Toast";
import {
  Badge, Button, CheckGroup, Chips, ConfirmModal, CopyButton, EmptyState, ErrorState, Field, Modal,
  Notice, PageHeader, T, TableSkeleton, inputClass,
} from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { placeholder, relTime, splitLines, validatePolicy, validateSecretName } from "../lib/validate";

const LOCATIONS: Array<{ value: Location; label: string }> = [
  { value: "headers", label: "Headers" },
  { value: "query", label: "Query" },
  { value: "body", label: "Body" },
];

type Dialog =
  | { kind: "create" }
  | { kind: "rotate"; secret: SecretMeta }
  | { kind: "policy"; secret: SecretMeta }
  | { kind: "delete"; secret: SecretMeta }
  | null;

export function SecretsPage() {
  const list = useAsync(() => api.listSecrets());
  const [dialog, setDialog] = useState<Dialog>(null);
  const toast = useToast();
  const stepUp = useStepUp();
  // Also after a cancel: if a save failed because the secret has changed, the next
  // dialog must start from what it is now.
  const close = () => (setDialog(null), list.reload());

  return (
    <>
      <PageHeader
        title="Secrets"
        subtitle="Keys your agents can use without ever seeing them. Values are write-only, so nobody can read one back, including you."
        actions={<Button variant="primary" onClick={() => setDialog({ kind: "create" })}>New secret</Button>}
      />

      {list.loading && !list.data ? (
        <TableSkeleton />
      ) : list.error ? (
        <ErrorState message={list.error} retry={list.reload} />
      ) : list.data && list.data.length === 0 ? (
        <div className={T.wrap}>
          <EmptyState
            title="No secrets yet"
            body="Add your first API key. It is encrypted with KMS before it is stored."
            action={<Button variant="primary" onClick={() => setDialog({ kind: "create" })}>New secret</Button>}
          />
        </div>
      ) : (
        <div className={T.wrap}>
          <table className={T.table}>
            <thead>
              <tr>
                <th>Name</th>
                <th>Value</th>
                <th>Hosts</th>
                <th>Routes</th>
                                <th className={T.right}></th>
              </tr>
            </thead>
            <tbody data-stagger>
              {list.data?.map((sec) => (
                <tr key={sec.name}>
                  <td className={T.nowrap}>
                    <div className={T.identity}>
                      <BrandTile host={sec.policy.allowed_hosts[0]} size={36} />
                      <div>
                        <div className="mono" style={{ fontWeight: 600 }}>{sec.name}</div>
                        <div className={T.hint}>
                          <code>{placeholder(sec.name)}</code><CopyButton text={placeholder(sec.name)} />
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className={T.nowrap}>
                    <span className="mono" aria-label={`Ends in ${sec.fingerprint}`}>••••{sec.fingerprint}</span>
                    <div className={T.hint} title={sec.rotated_at ? `Rotated ${relTime(sec.rotated_at)}` : "Never rotated"}>v{sec.version} · used {relTime(sec.last_used_at)}</div>
                  </td>
                  <td>
                    <Chips items={sec.policy.allowed_hosts} label="Allowed hosts" />
                    <div className={T.hint} title="Where placeholders may appear">placeholders in {sec.policy.allowed_in.join(", ")}</div>
                  </td>
                  <td>
                    <Chips items={sec.policy.allowed_routes} max={1} label="Allowed routes"
                      empty={<Badge tone="info">All routes</Badge>} />
                    {sec.policy.approval_routes.length > 0 && (
                      <div style={{ marginTop: 4 }}>
                        <Badge tone="warn">approval on {sec.policy.approval_routes.length} route{sec.policy.approval_routes.length === 1 ? "" : "s"}</Badge>
                      </div>
                    )}
                  </td>
                  <td className={T.right}>
                    <span className={`${T.btnRow} ${T.rowActions}`}>
                      <Button size="sm" onClick={() => setDialog({ kind: "policy", secret: sec })}>Policy</Button>
                      <Button size="sm" onClick={() => setDialog({ kind: "rotate", secret: sec })}>Rotate</Button>
                      <Button size="sm" variant="danger" onClick={() => setDialog({ kind: "delete", secret: sec })}>Delete</Button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {dialog?.kind === "create" && (
        <CreateModal onClose={close} onSaved={() => (close(), toast("Secret created"))} />
      )}
      {dialog?.kind === "rotate" && (
        <RotateModal secret={dialog.secret} onClose={close} onSaved={() => (close(), toast("Secret rotated"))} />
      )}
      {dialog?.kind === "policy" && (
        <PolicyModal secret={dialog.secret} onClose={close} onSaved={() => (close(), toast("Policy updated"))} />
      )}
      {dialog?.kind === "delete" && (
        <ConfirmModal
          title={`Delete ${dialog.secret.name}?`}
          description="Clients that use this secret will start getting secret_not_permitted. This cannot be undone."
          confirmLabel="Delete secret"
          onClose={close}
          onConfirm={async () => {
            if (!(await stepUp(`Delete secret ${dialog.secret.name}`))) return;
            await api.deleteSecret(dialog.secret.name);
            toast("Secret deleted");
          }}
        />
      )}
    </>
  );
}

/* ---------- Shared policy fields ---------- */

interface PolicyDraft {
  hosts: string;
  routes: string;
  allowedIn: Location[];
  approval: string;
}

const toDraft = (p: SecretPolicy): PolicyDraft => ({
  hosts: p.allowed_hosts.join("\n"),
  routes: p.allowed_routes.join("\n"),
  allowedIn: p.allowed_in,
  approval: p.approval_routes.join("\n"),
});

const fromDraft = (d: PolicyDraft): SecretPolicy => ({
  allowed_hosts: splitLines(d.hosts),
  allowed_routes: splitLines(d.routes),
  allowed_in: d.allowedIn,
  approval_routes: splitLines(d.approval),
});

function PolicyFields({ draft, set }: { draft: PolicyDraft; set: (d: PolicyDraft) => void }) {
  const warnBody = draft.allowedIn.includes("body") || draft.allowedIn.includes("query");
  return (
    <>
      <Field label="Allowed hosts" hint="One per line. Exact hostnames only, no wildcards.">
        {(id) => (
          <textarea id={id} className={inputClass} value={draft.hosts} placeholder="api.github.com"
            onChange={(e) => set({ ...draft, hosts: e.target.value })} />
        )}
      </Field>
      <Field label="Allowed routes (optional)" hint='Leave empty to allow every route on the allowed hosts. Or narrow it, one per line, like "GET /user/repos". "*" matches one path segment.'>
        {(id) => (
          <textarea id={id} className={inputClass} value={draft.routes} placeholder="All routes allowed"
            onChange={(e) => set({ ...draft, routes: e.target.value })} />
        )}
      </Field>
      <Field label="Placeholders allowed in" hint="Headers only is the safe default.">
        {() => (
          <CheckGroup label="Placeholder locations" options={LOCATIONS} value={draft.allowedIn}
            onChange={(allowedIn) => set({ ...draft, allowedIn })} />
        )}
      </Field>
      {warnBody && (
        <Notice>
          Allowing body or query lets an agent write the placeholder into content that gets published (for example an issue body).
          Keep this off unless you need it.
        </Notice>
      )}
      <Field label="Routes that need approval" hint="Optional. Matching calls pause until you approve them with a passkey.">
        {(id) => (
          <textarea id={id} className={inputClass} value={draft.approval} placeholder="POST /repos/*/issues"
            onChange={(e) => set({ ...draft, approval: e.target.value })} />
        )}
      </Field>
    </>
  );
}

/* ---------- Dialogs ---------- */

function ValueField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field label="Secret value" hint="Write-only. Stored encrypted, never shown again.">
      {(id) => (
        <input id={id} className={inputClass} type="password" autoComplete="off" spellCheck={false}
          value={value} onChange={(e) => onChange(e.target.value)} />
      )}
    </Field>
  );
}

function useSubmit(run: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return {
    busy,
    error,
    setError,
    submit: async () => {
      setBusy(true);
      setError(null);
      try {
        await run();
      } catch (e) {
        setError(e instanceof Error ? e.message : "Something went wrong.");
      } finally {
        setBusy(false);
      }
    },
  };
}

function CreateModal({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const stepUp = useStepUp();
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const [draft, setDraft] = useState<PolicyDraft>({ hosts: "", routes: "", allowedIn: ["headers"], approval: "" });
  const nameErr = name ? validateSecretName(name) : null;
  const f = useSubmit(async () => {
    const policy = fromDraft(draft);
    const err = validateSecretName(name) ?? (value ? null : "Enter the secret value.") ?? validatePolicy(policy);
    if (err) return f.setError(err);
    if (!(await stepUp(`Create secret ${name}`))) return;
    await api.putSecret({ name, value, policy });
    setValue(""); // drop our copy immediately
    onSaved();
  });

  return (
    <Modal
      title="New secret"
      description="Agents will reference it as a placeholder; the real value is injected only inside Valet."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={f.busy} onClick={f.submit}>Create secret</Button>
        </>
      }
    >
      <Field label="Name" error={nameErr} hint={name && !nameErr ? `Placeholder: ${placeholder(name)}` : "Example: GITHUB_TOKEN"}>
        {(id) => <input id={id} className={inputClass} value={name} autoComplete="off" spellCheck={false}
          onChange={(e) => setName(e.target.value.toUpperCase())} />}
      </Field>
      <ValueField value={value} onChange={setValue} />
      <PolicyFields draft={draft} set={setDraft} />
      {f.error && <p role="alert" style={{ color: "var(--bad)", marginBottom: 12 }}>{f.error}</p>}
    </Modal>
  );
}

function RotateModal({ secret, onClose, onSaved }: { secret: SecretMeta; onClose: () => void; onSaved: () => void }) {
  const stepUp = useStepUp();
  const [value, setValue] = useState("");
  const f = useSubmit(async () => {
    if (!value) return f.setError("Enter the new secret value.");
    if (!(await stepUp(`Rotate secret ${secret.name}`))) return;
    await api.rotateSecret(secret.name, value);
    setValue("");
    onSaved();
  });
  return (
    <Modal
      title={`Rotate ${secret.name}`}
      description="Valet uses the new value from the next request on. It keeps the old one, encrypted, for 24 hours and then deletes it."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={f.busy} onClick={f.submit}>Rotate</Button>
        </>
      }
    >
      <ValueField value={value} onChange={setValue} />
      {f.error && <p role="alert" style={{ color: "var(--bad)", marginBottom: 12 }}>{f.error}</p>}
    </Modal>
  );
}

function PolicyModal({ secret, onClose, onSaved }: { secret: SecretMeta; onClose: () => void; onSaved: () => void }) {
  const stepUp = useStepUp();
  const [draft, setDraft] = useState(() => toDraft(secret.policy));
  const f = useSubmit(async () => {
    const policy = fromDraft(draft);
    const err = validatePolicy(policy);
    if (err) return f.setError(err);
    if (!(await stepUp(`Change policy for ${secret.name}`))) return;
    await api.updatePolicy(secret.name, policy, secret.revision);
    onSaved();
  });
  return (
    <Modal
      title={`Policy for ${secret.name}`}
      description="A request must target one of the allowed hosts. If you list routes, it must match one of them too."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={f.busy} onClick={f.submit}>Save policy</Button>
        </>
      }
    >
      <PolicyFields draft={draft} set={setDraft} />
      {f.error && <p role="alert" style={{ color: "var(--bad)", marginBottom: 12 }}>{f.error}</p>}
    </Modal>
  );
}
