import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { Loader2, X } from "lucide-react";
import { useEffect, useId, useRef, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode,
  type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import type { Priority } from "../api";

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");
export { cx };

type Variant = "primary" | "secondary" | "ghost" | "danger";
export function Button({ variant = "secondary", busy, className, children, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; busy?: boolean }) {
  const styles: Record<Variant, string> = {
    primary: "bg-accent text-on-accent hover:brightness-110 font-semibold",
    secondary: "bg-surface-2 text-ink border border-line hover:border-muted",
    ghost: "text-muted hover:text-ink hover:bg-surface-2",
    danger: "bg-transparent text-danger border border-danger/50 hover:bg-danger/10",
  };
  return (
    <button {...rest} disabled={rest.disabled || busy}
      className={cx("inline-flex min-h-10 items-center justify-center gap-2 rounded-md px-3.5 text-sm transition-[filter,background-color,border-color,color] duration-150 disabled:opacity-50",
        styles[variant], className)}>
      {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function Field({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="block text-sm font-medium">{label}</label>
      {children(id)}
      {hint && !error && <p className="text-xs text-muted">{hint}</p>}
      {error && <p role="alert" className="text-xs text-danger">{error}</p>}
    </div>
  );
}

const inputCls = "min-h-10 rounded-md border border-line bg-bg px-3 text-sm text-ink placeholder:text-muted/70 focus:border-accent focus:outline-none";
// full width unless the caller sets its own width (w-auto, w-40, min-w-…)
const width = (c?: string) => (c && /(^|\s)(w-|min-w-)/.test(c) ? "" : "w-full");
export const Input = (p: InputHTMLAttributes<HTMLInputElement>) => <input {...p} className={cx(inputCls, width(p.className), p.className)} />;
export const Textarea = (p: TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea {...p} className={cx(inputCls, "w-full py-2", p.className)} />;
export const Select = (p: SelectHTMLAttributes<HTMLSelectElement>) => <select {...p} className={cx(inputCls, width(p.className), p.className)} />;

export function Card({ title, actions, children, className }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx("rounded-lg border border-line bg-surface", className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          {typeof title === "string" ? <h2 className="text-sm font-semibold">{title}</h2> : title}
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

const PRIO_LABEL: Record<Priority, string> = { P0: "P0 Critical", P1: "P1 Urgent", P2: "P2 High", P3: "P3 Medium", P4: "P4 Low" };
export function PriorityChip({ p, long }: { p: Priority; long?: boolean }) {
  const n = p.toLowerCase();
  return (
    <span className="code inline-flex items-center rounded px-1.5 py-0.5 font-medium whitespace-nowrap"
      style={{ color: `var(--${n})`, background: `var(--${n}-bg)` }} title={PRIO_LABEL[p]}>
      {long ? PRIO_LABEL[p] : p}
    </span>
  );
}

export function Tag({ children, tone = "muted" }: { children: ReactNode; tone?: "muted" | "ok" | "danger" | "accent" }) {
  const tones = { muted: "text-muted bg-surface-2", ok: "text-ok bg-[var(--ok-bg)]", danger: "text-danger bg-[var(--p0-bg)]",
    accent: "text-accent-ink bg-accent/10" };
  return <span className={cx("inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs whitespace-nowrap", tones[tone])}>{children}</span>;
}

export const TYPE_LABEL: Record<string, string> = { sca: "Dependency", secret: "Secret", sast: "Code", iac: "IaC", image: "Container", dast: "Website" };
export const STATE_LABEL: Record<string, string> = { open: "Open", confirmed: "Confirmed", false_positive: "False positive",
  accepted: "Accepted risk", fixed: "Fixed", ignored: "Ignored" };

export function Spinner({ label = "Loading" }: { label?: string }) {
  return <div role="status" className="flex items-center gap-2 p-6 text-sm text-muted"><Loader2 className="h-4 w-4 animate-spin" aria-hidden />{label}…</div>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-line px-6 py-10 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="mt-2 text-sm text-muted">{children}</div>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return <p role="alert" className="rounded-md border border-danger/40 bg-[var(--p0-bg)] px-3 py-2 text-sm text-danger">{(error as Error).message}</p>;
}

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean }) {
  const reduce = useReducedMotion();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    ref.current?.querySelector<HTMLElement>("input,select,textarea,button")?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      prev?.focus();
    };
  }, [open, onClose]);
  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 pt-[8vh]"
          initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: reduce ? 0 : 0.15 }}
          onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
          <motion.div ref={ref} role="dialog" aria-modal="true" aria-label={title}
            className={cx("w-full rounded-lg border border-line bg-surface shadow-2xl", wide ? "max-w-3xl" : "max-w-lg")}
            initial={{ y: reduce ? 0 : 8, opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: reduce ? 0 : 4, opacity: 0 }}
            transition={{ duration: reduce ? 0 : 0.18, ease: "easeOut" }}>
            <header className="flex items-center justify-between border-b border-line px-4 py-3">
              <h2 className="font-semibold">{title}</h2>
              <button onClick={onClose} aria-label="Close" className="flex h-10 w-10 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-ink">
                <X className="h-4 w-4" aria-hidden />
              </button>
            </header>
            <div className="p-4">{children}</div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: string; count?: number }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}
          className={cx("min-h-10 whitespace-nowrap border-b-2 px-3 text-sm transition-colors",
            value === t.id ? "border-accent text-ink" : "border-transparent text-muted hover:text-ink")}>
          {t.label}{t.count !== undefined && <span className="code ml-1.5 text-muted">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function dueLabel(iso: string | null): { text: string; overdue: boolean } {
  if (!iso) return { text: "next upgrade", overdue: false };
  const days = Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000);
  if (days < 0) return { text: `${-days}d overdue`, overdue: true };
  if (days === 0) return { text: "due today", overdue: true };
  return { text: `${days}d left`, overdue: false };
}

export function locationText(l: { file?: string; start_line?: number; url?: string; image?: string; resource?: string }): string {
  if (l.url) return l.url;
  let s = l.file ?? l.image ?? "";
  if (l.start_line) s += `:${l.start_line}`;
  return s;
}
