// Small hand-rolled component kit. Every user-supplied string is rendered as a
// React text node, never as HTML (PLAN.md D6).

import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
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
      {dot &&
        (tone === "ok" ? (
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.6"
            strokeLinecap="round" strokeLinejoin="round" aria-hidden>
            <path d="M5 12.5l4.5 4.5L19 7.5" />
          </svg>
        ) : (
          <span className={s.dot} />
        ))}
      {children}
    </span>
  );
}

/** HTTP method, fixed width so request paths line up in a column. */
export function Method({ children }: { children: ReactNode }) {
  return <span className={s.method}>{children}</span>;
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

export function Panel({ title, action, children, flush }: { title: string; action?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className={s.panel}>
      <div className={s.panelHead}>
        <h2>{title}</h2>
        {action}
      </div>
      <div className={flush ? undefined : s.panelBody}>{children}</div>
    </section>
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

export function Chips({
  items,
  mono = true,
  max = 2,
  empty = "none",
  label = "Items",
}: {
  items: string[];
  mono?: boolean;
  max?: number;
  empty?: ReactNode;
  label?: string;
}) {
  if (items.length === 0) return <span className={s.hint}>{empty}</span>;
  const shown = items.slice(0, max);
  return (
    <span className={s.chips}>
      {shown.map((i) => (
        <span key={i} className={cx(mono ? s.code : s.badge, s.chipText)} title={i}>
          {i}
        </span>
      ))}
      {items.length > max && <MoreChip items={items} hidden={items.length - max} mono={mono} label={label} />}
    </span>
  );
}

/** "+N" chip. Hover, focus or click opens a popover with the full list. */
function MoreChip({ items, hidden, mono, label }: { items: string[]; hidden: number; mono: boolean; label: string }) {
  const ref = useRef<HTMLButtonElement>(null);
  const timer = useRef<number>(0);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const id = useId();

  const open = () => {
    window.clearTimeout(timer.current);
    const r = ref.current?.getBoundingClientRect();
    if (!r) return;
    const width = 300;
    setPos({
      top: Math.min(r.bottom + 6, window.innerHeight - 120),
      left: Math.max(8, Math.min(r.left, window.innerWidth - width - 8)),
    });
  };
  const closeSoon = () => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setPos(null), 120);
  };

  useEffect(() => {
    if (!pos) return;
    const close = () => setPos(null);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("scroll", close, true);
    document.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("scroll", close, true);
      document.removeEventListener("keydown", onKey);
    };
  }, [pos]);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  return (
    <>
      <button
        ref={ref}
        type="button"
        className={s.more}
        aria-expanded={pos !== null}
        aria-controls={pos ? id : undefined}
        aria-label={`${hidden} more. Show all ${items.length} ${label.toLowerCase()}`}
        onMouseEnter={open}
        onMouseLeave={closeSoon}
        onFocus={open}
        onBlur={closeSoon}
        onClick={open}
      >
        +{hidden}
      </button>
      {pos &&
        createPortal(
        <div id={id} className={s.pop} role="dialog" aria-label={label} style={{ top: pos.top, left: pos.left }}
          onMouseEnter={open} onMouseLeave={closeSoon}>
          <div className={s.popHead}>{label} <span>{items.length}</span></div>
          <ul className={s.popList}>
            {items.map((i) => (
              <li key={i} className={mono ? s.popMono : undefined}>{i}</li>
            ))}
          </ul>
        </div>
        ,
          document.body,
        )}
    </>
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
  nowrap: s.nowrap,
  btnRow: s.btnRow,
  identity: s.identity,
  req: s.req,
  toolbar: s.toolbar,
  toolbarEnd: s.toolbarEnd,
  rowActions: s.rowActions,
  eyebrow: s.eyebrow,
  linkBtn: s.linkBtn,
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
export const selectClass = `${s.input} ${s.select}`;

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


/* ---------- Section header ---------- */

export function SectionHead({ title, action }: { title: string; action?: ReactNode }) {
  return (
    <div className={s.sectionHead}>
      <h2>{title}</h2>
      {action}
    </div>
  );
}

/* ---------- Tabs: underline slides to the active tab ---------- */

export function Tabs<V extends string>({
  tabs,
  value,
  onChange,
  label,
}: {
  tabs: Array<{ value: V; label: string; count?: number }>;
  value: V;
  onChange: (v: V) => void;
  label: string;
}) {
  const list = useRef<HTMLDivElement>(null);

  const measure = () => {
    const el = list.current;
    const on = el?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (!el || !on) return;
    el.style.setProperty("--x", `${on.offsetLeft}px`);
    el.style.setProperty("--w", `${on.offsetWidth}px`);
  };

  useLayoutEffect(() => {
    measure();
    // enable the slide only after the first placement, so it does not fly in from 0
    const id = requestAnimationFrame(() => list.current?.setAttribute("data-ready", "true"));
    return () => cancelAnimationFrame(id);
  }, []);
  useLayoutEffect(measure, [value, tabs]);
  useEffect(() => {
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, []);

  const onKey = (e: ReactKeyboardEvent) => {
    const i = tabs.findIndex((t) => t.value === value);
    const next = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : null;
    if (next === null) return;
    e.preventDefault();
    const t = tabs[(next + tabs.length) % tabs.length];
    if (t) {
      onChange(t.value);
      requestAnimationFrame(() => list.current?.querySelector<HTMLElement>('[aria-selected="true"]')?.focus());
    }
  };

  return (
    <div ref={list} className={s.tabs} role="tablist" aria-label={label} onKeyDown={onKey}>
      {tabs.map((t) => (
        <button
          key={t.value}
          type="button"
          role="tab"
          aria-selected={t.value === value}
          tabIndex={t.value === value ? 0 : -1}
          className={cx(s.tab, t.value === value && s.tabOn)}
          onClick={() => onChange(t.value)}
        >
          {t.label}
          {t.count !== undefined && <span className={s.tabCount}>{t.count}</span>}
        </button>
      ))}
      <span className={s.indicator} aria-hidden />
    </div>
  );
}

/* ---------- Code block with copy ---------- */

export function CopyIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden>
      <rect x="9" y="9" width="11" height="11" rx="1" />
      <path d="M5 15V5a1 1 0 0 1 1-1h10" />
    </svg>
  );
}

export function CodeBlock({ code, label }: { code: string; label?: string }) {
  const toast = useToast();
  return (
    <div className={s.codeBlock}>
      {label && <span className={cx(s.eyebrow, s.codeLabel)}>{label}</span>}
      <pre>{code}</pre>
      <Button
        variant="ghost"
        size="sm"
        className={cx(s.iconBtn, s.codeCopy)}
        aria-label="Copy to clipboard"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(code);
            toast("Copied to clipboard");
          } catch {
            toast("Copy failed. Select the text manually.", "bad");
          }
        }}
      >
        <CopyIcon />
      </Button>
    </div>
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
