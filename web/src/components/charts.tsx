import { useState } from "react";
import type { Priority } from "../api";

const PRIOS: Priority[] = ["P0", "P1", "P2", "P3", "P4"];

/** Horizontal bars, one per priority. Label + count are always text; color only reinforces. */
export function PriorityBars({ data, onPick }: { data: Partial<Record<Priority, number>>; onPick?: (p: Priority) => void }) {
  const max = Math.max(1, ...PRIOS.map((p) => data[p] ?? 0));
  return (
    <ul className="space-y-2" aria-label="Open findings by priority">
      {PRIOS.map((p) => {
        const n = data[p] ?? 0;
        return (
          <li key={p}>
            <button onClick={() => onPick?.(p)} disabled={!onPick || !n}
              className="grid w-full grid-cols-[52px_1fr_40px] items-center gap-3 rounded px-1 py-1 text-left hover:bg-surface-2 disabled:cursor-default disabled:hover:bg-transparent">
              <span className="code font-medium" style={{ color: `var(--${p.toLowerCase()})` }}>{p}</span>
              <span className="h-2.5 rounded-r bg-surface-2" aria-hidden>
                <span className="block h-full rounded-r" style={{ width: `${(n / max) * 100}%`, minWidth: n ? 4 : 0,
                  background: `var(--${p.toLowerCase()})` }} />
              </span>
              <span className="code text-right">{n}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

interface TrendPoint { date: string; new: number; fixed: number }

/** Two-series line chart (new vs fixed per day) with a crosshair tooltip and a legend. One y-axis. */
export function TrendChart({ data }: { data: TrendPoint[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 640, H = 180, L = 32, R = 12, T = 12, B = 24;
  const max = Math.max(4, ...data.flatMap((d) => [d.new, d.fixed]));
  const x = (i: number) => L + (i * (W - L - R)) / Math.max(1, data.length - 1);
  const y = (v: number) => T + (H - T - B) * (1 - v / max);
  const path = (k: "new" | "fixed") => data.map((d, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join("");
  const ticks = [0, Math.round(max / 2), max];
  const h = hover !== null ? data[hover] : null;
  const fmt = (s: string) => new Date(s + "T00:00:00").toLocaleDateString(undefined, { month: "short", day: "numeric" });

  return (
    <figure>
      <div className="mb-2 flex gap-4 text-xs text-muted" aria-hidden>
        <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded" style={{ background: "var(--series-new)" }} />New</span>
        <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded" style={{ background: "var(--series-fixed)" }} />Fixed</span>
      </div>
      <div className="relative">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img"
          aria-label={`New and fixed findings per day over the last ${data.length} days`}
          onMouseLeave={() => setHover(null)}
          onMouseMove={(e) => {
            const r = (e.currentTarget as SVGSVGElement).getBoundingClientRect();
            const px = ((e.clientX - r.left) / r.width) * W;
            setHover(Math.max(0, Math.min(data.length - 1, Math.round(((px - L) / (W - L - R)) * (data.length - 1)))));
          }}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={L} x2={W - R} y1={y(t)} y2={y(t)} stroke="var(--border)" strokeDasharray={t ? "2 4" : undefined} />
              <text x={L - 6} y={y(t) + 4} textAnchor="end" fontSize="10" fill="var(--muted)">{t}</text>
            </g>
          ))}
          {data.length > 0 && [0, Math.floor(data.length / 2), data.length - 1].map((i) => (
            <text key={i} x={x(i)} y={H - 6} textAnchor={i === 0 ? "start" : i === data.length - 1 ? "end" : "middle"}
              fontSize="10" fill="var(--muted)">{fmt(data[i].date)}</text>
          ))}
          <path d={path("new")} fill="none" stroke="var(--series-new)" strokeWidth="2" strokeLinejoin="round" />
          <path d={path("fixed")} fill="none" stroke="var(--series-fixed)" strokeWidth="2" strokeLinejoin="round" />
          {hover !== null && h && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={T} y2={H - B} stroke="var(--muted)" strokeOpacity="0.5" />
              <circle cx={x(hover)} cy={y(h.new)} r="4" fill="var(--series-new)" stroke="var(--surface)" strokeWidth="2" />
              <circle cx={x(hover)} cy={y(h.fixed)} r="4" fill="var(--series-fixed)" stroke="var(--surface)" strokeWidth="2" />
            </g>
          )}
        </svg>
        {hover !== null && h && (
          <div className="pointer-events-none absolute top-0 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-lg"
            style={{ left: `${(x(hover) / W) * 100}%`, transform: `translateX(${hover > data.length / 2 ? "-105%" : "5%"})` }}>
            <p className="font-medium">{fmt(h.date)}</p>
            <p className="text-muted">New <span className="code text-ink">{h.new}</span> · Fixed <span className="code text-ink">{h.fixed}</span></p>
          </div>
        )}
      </div>
      <details className="mt-2 text-xs text-muted">
        <summary>Show as table</summary>
        <table className="mt-2 w-full text-left">
          <thead><tr><th className="py-1 font-medium">Date</th><th className="font-medium">New</th><th className="font-medium">Fixed</th></tr></thead>
          <tbody>{data.filter((d) => d.new || d.fixed).map((d) => (
            <tr key={d.date} className="border-t border-line"><td className="py-1">{fmt(d.date)}</td><td className="code">{d.new}</td><td className="code">{d.fixed}</td></tr>
          ))}</tbody>
        </table>
      </details>
    </figure>
  );
}
