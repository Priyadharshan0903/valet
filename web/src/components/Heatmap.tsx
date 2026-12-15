import { memo, useMemo, useRef, type FocusEvent, type MouseEvent } from "react";
import type { AuditSummary } from "../api";
import { WEEKDAYS, addDays, dayKey, prettyDay, startOfDay, weekdayIndex } from "../lib/dates";
import s from "./Heatmap.module.css";

export type Metric = "all" | "denied";

const WEEKS = 13; // ~90 days, matching audit retention
const HINT = "Hover a cell for details. Click a day to filter the log.";

function level(count: number, max: number): 0 | 1 | 2 | 3 | 4 {
  if (count <= 0 || max <= 0) return 0;
  return Math.min(4, Math.max(1, Math.ceil((count / max) * 4))) as 1 | 2 | 3 | 4;
}

export const Heatmap = memo(function Heatmap({
  summary,
  metric,
  onMetric,
  selectedDay,
  onSelectDay,
}: {
  summary: AuditSummary;
  metric: Metric;
  onMetric: (m: Metric) => void;
  selectedDay: string | null;
  onSelectDay: (day: string | null) => void;
}) {
  // The readout is written straight to the DOM. Hovering never re-renders the
  // ~250 cells, which is what made the first version feel slow.
  const readout = useRef<HTMLSpanElement>(null);
  const show = (text: string) => {
    if (readout.current) readout.current.textContent = text;
  };
  const tipOf = (e: MouseEvent | FocusEvent) => (e.target as HTMLElement).closest<HTMLElement>("[data-tip]")?.dataset.tip;
  const onOver = (e: MouseEvent | FocusEvent) => {
    const tip = tipOf(e);
    if (tip) show(tip);
  };
  const onOut = () => show(HINT);

  const model = useMemo(() => {
    const val = (b: { total: number; denied: number } | undefined) => (metric === "all" ? b?.total ?? 0 : b?.denied ?? 0);
    const today = startOfDay(new Date());
    const start = addDays(today, -(weekdayIndex(today) + (WEEKS - 1) * 7));
    const byDay = new Map(summary.days.map((d) => [d.day, d]));
    const days = Array.from({ length: WEEKS * 7 }, (_, i) => {
      const date = addDays(start, i);
      const key = dayKey(date);
      const b = byDay.get(key);
      return { date, key, future: date > today, bucket: b };
    });
    const grid = Array.from({ length: 7 }, (_, wd) =>
      Array.from({ length: 24 }, (_, h) => summary.hours.find((x) => x.weekday === wd && x.hour === h)),
    );
    const dayMax = Math.max(0, ...days.map((d) => val(d.bucket)));
    const hourMax = Math.max(0, ...summary.hours.map(val));
    const months = days
      .map((d, i) => ({ d, col: Math.floor(i / 7) }))
      .filter(({ d }) => weekdayIndex(d.date) === 0 && (d.date.getDate() <= 7 || d.key === days[0]!.key))
      .map(({ d, col }) => ({ col, label: d.date.toLocaleDateString(undefined, { month: "short" }) }));
    return { days, grid, dayMax, hourMax, months, val };
  }, [summary, metric]);

  const sum = (b: { total: number; denied: number } | undefined) => `${b?.total ?? 0} requests, ${b?.denied ?? 0} denied`;

  return (
    <section className={s.wrap} data-metric={metric} aria-label="Activity heatmap">
      <header className={s.head}>
        <div>
          <span className={s.eyebrow}>Activity over the last 90 days</span>
          <div className={s.summary}>
            <strong>{summary.total.toLocaleString()}</strong> requests, <strong className={s.deniedText}>{summary.denied.toLocaleString()}</strong> denied
          </div>
        </div>
        <div className={s.seg} role="group" aria-label="Heatmap metric">
          {(["all", "denied"] as const).map((m) => (
            <button key={m} type="button" aria-pressed={metric === m} className={metric === m ? s.segOn : ""} onClick={() => onMetric(m)}>
              {m === "all" ? "All requests" : "Denied only"}
            </button>
          ))}
        </div>
      </header>

      <div className={s.grids}>
        <div>
          <span className={s.label}>Day by day</span>
          <div className={s.calendar}>
            <div className={s.months} style={{ gridTemplateColumns: `repeat(${WEEKS}, var(--cell))` }} aria-hidden>
              {model.months.map((m) => (
                <span key={m.col} style={{ gridColumn: m.col + 1 }}>{m.label}</span>
              ))}
            </div>
            <div className={s.rowLabels} aria-hidden>
              {WEEKDAYS.map((d, i) => <span key={d}>{i % 2 === 0 ? d : ""}</span>)}
            </div>
            <div className={s.dayGrid} role="grid" aria-label="Requests per day"
              onMouseOver={onOver} onFocus={onOver} onMouseLeave={onOut} onBlur={onOut}>
              {model.days.map((d) =>
                d.future ? (
                  <span key={d.key} className={s.void} aria-hidden />
                ) : (
                  <button
                    key={d.key}
                    type="button"
                    className={`${s.cell} ${selectedDay === d.key ? s.picked : ""}`}
                    data-l={level(model.val(d.bucket), model.dayMax)}
                    data-tip={`${prettyDay(d.date)}  ·  ${sum(d.bucket)}`}
                    aria-pressed={selectedDay === d.key}
                    aria-label={`${prettyDay(d.date)}: ${sum(d.bucket)}`}
                    onClick={() => onSelectDay(selectedDay === d.key ? null : d.key)}
                  />
                ),
              )}
            </div>
          </div>
        </div>

        <div className={s.hours}>
          <span className={s.label}>When it happens</span>
          <div className={s.hourWrap}>
            <div className={s.rowLabels} aria-hidden>
              {WEEKDAYS.map((d, i) => <span key={d}>{i % 2 === 0 ? d : ""}</span>)}
            </div>
            <div className={s.hourGrid} role="img" aria-label="Requests by weekday and hour of day"
              onMouseOver={onOver} onMouseLeave={onOut}>
              {model.grid.flatMap((row, wd) =>
                row.map((b, h) => (
                  <span key={`${wd}-${h}`} className={s.hcell} data-l={level(model.val(b), model.hourMax)}
                    data-tip={`${WEEKDAYS[wd]} ${String(h).padStart(2, "0")}:00  ·  ${sum(b)}`} />
                )),
              )}
            </div>
            <div className={s.hourAxis} aria-hidden>
              {[0, 6, 12, 18].map((h) => <span key={h} style={{ gridColumn: h + 1 }}>{String(h).padStart(2, "0")}</span>)}
            </div>
          </div>
        </div>
      </div>

      <footer className={s.foot}>
        <span ref={readout} className={s.readout} aria-live="polite">{HINT}</span>
        <span className={s.legend} aria-hidden>
          Less
          {[0, 1, 2, 3, 4].map((l) => <i key={l} className={s.hcell} data-l={l} />)}
          More
        </span>
      </footer>
    </section>
  );
});
