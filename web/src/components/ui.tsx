// Small hand-rolled component kit. Every user-supplied string is rendered as a
// React text node, never as HTML (PLAN.md D6).

import {
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
} from "react";
import s from "./ui.module.css";
import { useToast } from "./Toast";

const cx = (...c: Array<string | false | undefined>) => c.filter(Boolean).join(" ");

/* ---------- Button ---------- */

interface BtnProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "default" | "primary" | "danger" | "dangerSolid" | "ghost";
  size?: "md" | "sm";
  busy?: boolean;
}

export function Button({ variant = "default", size = "md", busy, children, disabled, ...rest }: BtnProps) {
  return (
    <button
      type="button"
      {...rest}
      disabled={disabled || busy}
      className={cx(
        s.btn,
        variant === "primary" && s.primary,
        (variant === "danger" || variant === "dangerSolid") && s.danger,
        variant === "dangerSolid" && s.solid,
        variant === "ghost" && s.ghost,
        size === "sm" && s.sm,
        rest.className,
      )}
    >
      {busy && <span className={s.spinner} aria-hidden />}
      {children}
    </button>
  );
}

/* ---------- Badge ---------- */

export type Tone = "neutral" | "ok" | "warn" | "bad" | "info";

export function Badge({ tone = "neutral", dot, children }: { tone?: Tone; dot?: boolean; children: ReactNode }) {
  return (
    <span className={cx(s.badge, tone !== "neutral" && s[tone])}>
      {dot && <span className={s.dot} />}
      {children}
    </span>
  );
}

/* ---------- Layout bits ---------- */

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className={s.pageHead}>
      <div>
        <h1>{title}</h1>
        {subtitle && <p>{subtitle}</p>}
      </div>
      <div>{actions}</div>
    </div>
  );
}

export function Card({ children }: { children: ReactNode }) {
  return <div className={s.card}>{children}</div>;
}

export function EmptyState({ title, body, action }: { title: string; body?: string; action?: ReactNode }) {
  return (
    <div className={s.empty}>
      <strong>{title}</strong>
      {body && <span>{body}</span>}
      {action}
    </div>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return <div className={s.notice}>{children}</div>;
}

export function Chips({ items, mono = true }: { items: string[]; mono?: boolean }) {
  if (items.length === 0) return <span className={s.hint}>none</span>;
  return (
    <span className={s.chips}>
      {items.map((i) => (
        <span key={i} className={mono ? s.code : s.badge}>
          {i}
        </span>
      ))}
    </span>
  );
}

export function TableSkeleton({ rows = 3 }: { rows?: number }) {
  return (
    <Card>
      <div className={s.empty}>
        {Array.from({ length: rows }, (_, i) => (
          <div key={i} className={s.skeleton} aria-hidden />
        ))}
        <span className={s.hint}>Loading…</span>
      </div>
    </Card>
  );
}

export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  return (
    <Card>
      <EmptyState
        title="Something went wrong"
        body={message}
        action={retry && <Button onClick={retry}>Try again</Button>}
      />
    </Card>
  );
}

export const T = {
  wrap: s.tableWrap,
  table: s.table,
  right: s.right,
  hint: s.hint,
  code: s.code,
};

/* ---------- Form fields ---------- */

interface FieldProps {
  label: string;
  hint?: string;
  error?: string | null;
  children: (id: string) => ReactNode;
}

export function Field({ label, hint, error, children }: FieldProps) {
  const id = useId();
  return (
    <div className={s.field}>
      <label className={s.label} htmlFor={id}>
        {label}
      </label>
      {children(id)}
      {error ? <span className={s.err} role="alert">{error}</span> : hint ? <span className={s.hint}>{hint}</span> : null}
    </div>
  );
}

export const inputClass = s.input;

export function CheckGroup<V extends string>({
  options,
  value,
  onChange,
  label,
}: {
  options: Array<{ value: V; label: string }>;
  value: V[];
  onChange: (v: V[]) => void;
  label: string;
}) {
  return (
    <div className={s.checks} role="group" aria-label={label}>
      {options.map((o) => (
        <label key={o.value} className={s.check}>
          <input
            type="checkbox"
            checked={value.includes(o.value)}
            onChange={(e) => onChange(e.target.checked ? [...value, o.value] : value.filter((x) => x !== o.value))}
          />
          {o.label}
        </label>
      ))}
    </div>
  );
}

/* ---------- Modal ---------- */

interface ModalProps {
  title: string;
  description?: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}

export function Modal({ title, description, onClose, children, footer }: ModalProps) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();

  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    const first = ref.current?.querySelector<HTMLElement>("input,textarea,select,button:not([data-close])");
    first?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "Tab" && ref.current) {
        const f = ref.current.querySelectorAll<HTMLElement>("input,textarea,select,button,[href]");
        const list = [...f].filter((el) => !el.hasAttribute("disabled"));
        const a = list[0];
        const z = list[list.length - 1];
        if (!a || !z) return;
        if (e.shiftKey && document.activeElement === a) (e.preventDefault(), z.focus());
        else if (!e.shiftKey && document.activeElement === z) (e.preventDefault(), a.focus());
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      prev?.focus();
    };
  }, [onClose]);

  return (
    <div className={s.overlay} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} className={s.modal} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className={s.modalHead}>
          <h2 id={titleId}>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        <div className={s.modalBody}>{children}</div>
        {footer && <div className={s.modalFoot}>{footer}</div>}
      </div>
    </div>
  );
}

/** Confirm dialog for destructive actions that are not one-click by design. */
export function ConfirmModal({
  title,
  description,
  confirmLabel,
  onConfirm,
  onClose,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={title}
      description={description}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="dangerSolid"
            busy={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onConfirm();
                onClose();
              } finally {
                setBusy(false);
              }
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <span />
    </Modal>
  );
}

/* ---------- Copy ---------- */

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const toast = useToast();
  return (
    <Button
      size="sm"
      variant="ghost"
      aria-label={`${label} ${text}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          toast("Copied to clipboard");
        } catch {
          toast("Copy failed. Select the text manually.", "bad");
        }
      }}
    >
      {label}
    </Button>
  );
}
