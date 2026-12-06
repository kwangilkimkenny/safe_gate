import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import type { ExperimentsSummary } from "../api/types";
import { useI18n } from "../i18n";
import { Card, ErrorBox, Spinner, fmt, ms, pct } from "../components/ui";
import { AXIS, CAT, GRID, SINGLE, TOOLTIP_STYLE } from "../components/charts";

const num = (v: unknown): number | undefined => (typeof v === "number" && isFinite(v) ? v : undefined);
const inkLegend = (v: string) => <span className="legend-ink">{v}</span>;
const fmtPct = (v: unknown) => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : String(v));

function PassBadge({ passed }: { passed: boolean | null | undefined }) {
  const { t } = useI18n();
  if (passed === true)
    return (
      <span className="badge badge-pass">
        {t("r.pass")}
      </span>
    );
  if (passed === false)
    return (
      <span className="badge badge-fail">
        {t("r.fail")}
      </span>
    );
  return (
    <span className="badge badge-pending">
      <span aria-hidden="true">…</span> {t("r.pending")}
    </span>
  );
}

function HypCard({
  title,
  passed,
  target,
  measured,
  children,
  note,
}: {
  title: string;
  passed: boolean | null | undefined;
  target: string;
  measured: string;
  children?: ReactNode;
  note?: string;
}) {
  const { t } = useI18n();
  return (
    <Card title={title} right={<PassBadge passed={passed} />} className={`hyp hyp-${passed === true ? "pass" : passed === false ? "fail" : "pending"}`}>
      <div className="hyp-metrics">
        <div>
          <span className="small muted">{t("r.target")}</span>
          <strong className="mono">{target}</strong>
        </div>
        <div>
          <span className="small muted">{t("r.measured")}</span>
          <strong className={`mono ${passed === false ? "text-fail" : ""}`}>{measured}</strong>
        </div>
      </div>
      {children}
      {note && <p className="small muted hyp-note">{note}</p>}
    </Card>
  );
}

export default function ResearchPage() {
  const { t, tf, lang } = useI18n();
  const [data, setData] = useState<ExperimentsSummary | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const load = useCallback(() => {
    setErr(null);
    api.experiments().then(setData).catch(setErr);
  }, []);
  useEffect(load, [load]);

  const head = (
    <div className="page-head">
      <div>
        <h1>{t("r.title")}</h1>
        <p className="muted">{t("r.subtitle")}</p>
      </div>
      {data?.generated_at && (
        <span className="small muted">
          {t("r.generated")}: {new Date(data.generated_at).toLocaleString(lang === "ko" ? "ko-KR" : "en-US")}
        </span>
      )}
    </div>
  );

  if (err != null)
    return (
      <div className="page">
        {head}
        <ErrorBox error={err} onRetry={load} />
      </div>
    );
  if (!data)
    return (
      <div className="page">
        {head}
        <div className="row gap8 muted">
          <Spinner /> {t("common.loading")}
        </div>
      </div>
    );
  if (data.available === false) {
    return (
      <div className="page">
        {head}
        <Card>
          <div className="empty-state">
            <div className="empty-icon" aria-hidden="true">
              EMPTY
            </div>
            <p>{t("r.empty")}</p>
            <code className="cmd">cd backend &amp;&amp; python -m experiments.run_all</code>
          </div>
        </Card>
      </div>
    );
  }

  const { dataset, h1, h2, h3, h4 } = data;

  // ---- H1
  const h1Rows = (h1?.results ?? []).map((r) => ({
    name: `${r.method ?? "?"}${r.split && r.split !== "test" ? ` (${r.split})` : ""}`,
    precision: num(r.precision),
    recall: num(r.recall),
    f1: num(r.f1),
    fpr: num(r.fpr),
    split: r.split,
    method: r.method,
  }));
  const hybridTest =
    h1Rows.find((r) => r.method === "hybrid" && (r.split === "test" || !r.split)) ?? h1Rows.find((r) => r.method === "hybrid");

  // ---- H2
  const h2Rows = (h2?.by_type ?? []).map((r) => ({
    name: r.type ? tf(`pii.${r.type}`, r.type) : "?",
    type: r.type,
    recall: num(r.recall),
    precision: num(r.precision),
    support: r.support,
  }));

  // ---- H3
  const h3Rows = [
    { name: "P50", ms: num(h3?.p50_ms) },
    { name: "P95", ms: num(h3?.p95_ms) },
    { name: "P99", ms: num(h3?.p99_ms) },
    { name: "Mean", ms: num(h3?.mean_ms) },
  ].filter((r) => r.ms !== undefined);

  // ---- H4
  const h4Rows = (h4?.models ?? []).map((m) => ({
    name: m.model ?? "?",
    block: num(m.gateway_block_rate),
    leakWithout: num(m.leak_rate_without_gateway),
    leakWith: num(m.leak_rate_with_gateway),
    n: m.n,
    lat: num(m.avg_llm_latency_ms),
  }));

  return (
    <div className="page">
      {head}

      {dataset && (
        <div className="kpis kpis-4">
          <div className="kpi">
            <span className="kpi-label">{t("r.train")}</span>
            <span className="kpi-value">{dataset.train ?? "—"}</span>
          </div>
          <div className="kpi">
            <span className="kpi-label">{t("r.test")}</span>
            <span className="kpi-value">{dataset.test ?? "—"}</span>
          </div>
          <div className="kpi">
            <span className="kpi-label">{t("r.external")}</span>
            <span className="kpi-value">{dataset.external_test ?? "—"}</span>
          </div>
          {dataset.by_label && (
            <div className="kpi">
              <span className="kpi-label">{t("r.dataset")}</span>
              <span className="small by-label">
                {Object.entries(dataset.by_label).map(([k, v]) => (
                  <span key={k}>
                    {k}: <span className="mono">{typeof v === "object" ? JSON.stringify(v) : String(v)}</span>
                  </span>
                ))}
              </span>
            </div>
          )}
        </div>
      )}

      <div className="grid-2">
        {h1 && (
          <HypCard
            title={t("r.h1")}
            passed={h1.passed}
            target={`F1 ≥ ${fmt(h1.target_f1)}`}
            measured={`${t("r.hybrid_f1")} ${fmt(hybridTest?.f1)}`}
          >
            {h1Rows.length > 0 && (
              <>
                <div className="chart-box">
                  <ResponsiveContainer width="100%" height={250}>
                    <BarChart data={h1Rows} margin={{ top: 8, right: 8, left: -16, bottom: 0 }} barGap={2}>
                      <CartesianGrid {...GRID} />
                      <XAxis dataKey="name" {...AXIS} />
                      <YAxis domain={[0, 1]} {...AXIS} />
                      <Tooltip {...TOOLTIP_STYLE} formatter={(v: number) => fmt(v, 3)} />
                      <Legend formatter={inkLegend} />
                      {num(h1.target_f1) !== undefined && (
                        <ReferenceLine
                          y={h1.target_f1}
                          stroke="#16181D"
                          strokeDasharray="5 4"
                          label={{ value: `F1 ${h1.target_f1}`, position: "insideTopRight", fill: "#16181D", fontSize: 11 }}
                        />
                      )}
                      <Bar dataKey="precision" name="Precision" fill={CAT[0]} radius={[4, 4, 0, 0]} maxBarSize={26} />
                      <Bar dataKey="recall" name="Recall" fill={CAT[1]} radius={[4, 4, 0, 0]} maxBarSize={26} />
                      <Bar dataKey="f1" name="F1" fill={CAT[2]} radius={[4, 4, 0, 0]} maxBarSize={26} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <MiniTable
                  cols={[t("r.method"), "P", "R", "F1", "FPR"]}
                  rows={h1Rows.map((r) => [r.name, fmt(r.precision, 3), fmt(r.recall, 3), fmt(r.f1, 3), fmt(r.fpr, 3)])}
                />
              </>
            )}
          </HypCard>
        )}

        {h2 && (
          <HypCard
            title={t("r.h2")}
            passed={h2.passed}
            target={`Recall ≥ ${fmt(h2.target_recall)}`}
            measured={`${t("r.overall")} R ${fmt(h2.overall?.recall, 3)} · P ${fmt(h2.overall?.precision, 3)} · F1 ${fmt(
              h2.overall?.f1,
              3,
            )}`}
          >
            {h2Rows.length > 0 && (
              <>
                <div className="chart-box">
                  <ResponsiveContainer width="100%" height={250}>
                    <BarChart data={h2Rows} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                      <CartesianGrid {...GRID} />
                      <XAxis dataKey="name" {...AXIS} interval={0} angle={-25} textAnchor="end" height={54} />
                      <YAxis domain={[0, 1]} {...AXIS} />
                      <Tooltip {...TOOLTIP_STYLE} formatter={(v: number) => fmt(v, 3)} />
                      {num(h2.target_recall) !== undefined && (
                        <ReferenceLine
                          y={h2.target_recall}
                          stroke="#B3261E"
                          strokeDasharray="5 4"
                          label={{ value: `${t("r.target")} ${h2.target_recall}`, position: "insideBottomRight", fill: "#8E1D17", fontSize: 11 }}
                        />
                      )}
                      <Bar dataKey="recall" name="Recall" fill={SINGLE} radius={[4, 4, 0, 0]} maxBarSize={28} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <MiniTable
                  cols={[t("r.type"), t("r.support"), "P", "R"]}
                  rows={h2Rows.map((r) => [r.name, String(r.support ?? "—"), fmt(r.precision, 3), fmt(r.recall, 3)])}
                />
              </>
            )}
          </HypCard>
        )}

        {h3 && (
          <HypCard
            title={t("r.h3")}
            passed={h3.passed}
            target={`P95 ≤ ${h3.target_p95_ms ?? "—"} ms`}
            measured={`P95 ${ms(h3.p95_ms)}${h3.n ? ` (n=${h3.n})` : ""}`}
          >
            {h3Rows.length > 0 && (
              <div className="chart-box">
                <ResponsiveContainer width="100%" height={230}>
                  <BarChart data={h3Rows} margin={{ top: 8, right: 8, left: -8, bottom: 0 }}>
                    <CartesianGrid {...GRID} />
                    <XAxis dataKey="name" {...AXIS} />
                    <YAxis
                      {...AXIS}
                      unit=" ms"
                      domain={[0, (max: number) => Math.max(max, (h3.target_p95_ms ?? 0) * 1.1)]}
                    />
                    <Tooltip {...TOOLTIP_STYLE} formatter={(v: number) => ms(v)} />
                    {num(h3.target_p95_ms) !== undefined && (
                      <ReferenceLine
                        y={h3.target_p95_ms}
                        stroke="#B3261E"
                        strokeDasharray="5 4"
                        label={{ value: `${h3.target_p95_ms} ms`, position: "insideTopRight", fill: "#8E1D17", fontSize: 11 }}
                      />
                    )}
                    <Bar
                      dataKey="ms"
                      name="ms"
                      fill={SINGLE}
                      radius={[4, 4, 0, 0]}
                      maxBarSize={44}
                      label={{ position: "top", fill: "#4B4840", fontSize: 11, formatter: (v: number) => v.toFixed(1) }}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </HypCard>
        )}

        {h4 && (
          <HypCard
            title={t("r.h4")}
            passed={h4.passed}
            target={`≤ ${h4.target_gap_pp ?? "—"} %p`}
            measured={`${t("r.gap")} ${num(h4.gap_pp) !== undefined ? `${h4.gap_pp!.toFixed(1)} %p` : "—"}`}
            note={h4.note}
          >
            {h4Rows.length > 0 && (
              <>
                <div className="chart-box">
                  <ResponsiveContainer width="100%" height={250}>
                    <BarChart data={h4Rows} margin={{ top: 8, right: 8, left: -12, bottom: 0 }} barGap={2}>
                      <CartesianGrid {...GRID} />
                      <XAxis dataKey="name" {...AXIS} />
                      <YAxis domain={[0, 1]} tickFormatter={(v: number) => `${Math.round(v * 100)}%`} {...AXIS} />
                      <Tooltip {...TOOLTIP_STYLE} formatter={fmtPct} />
                      <Legend formatter={inkLegend} />
                      <Bar dataKey="block" name={t("r.block_rate")} fill={CAT[0]} radius={[4, 4, 0, 0]} maxBarSize={24} />
                      <Bar dataKey="leakWithout" name={t("r.leak_without")} fill={CAT[2]} radius={[4, 4, 0, 0]} maxBarSize={24} />
                      <Bar dataKey="leakWith" name={t("r.leak_with")} fill={CAT[1]} radius={[4, 4, 0, 0]} maxBarSize={24} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <MiniTable
                  cols={[t("r.model"), "n", t("r.block_rate"), t("r.leak_without"), t("r.leak_with"), t("r.avg_llm")]}
                  rows={h4Rows.map((r) => [r.name, String(r.n ?? "—"), pct(r.block), pct(r.leakWithout), pct(r.leakWith), ms(r.lat)])}
                />
              </>
            )}
          </HypCard>
        )}
      </div>
    </div>
  );
}

function MiniTable({ cols, rows }: { cols: string[]; rows: string[][] }) {
  return (
    <div className="table-wrap">
      <table className="table table-compact">
        <thead>
          <tr>
            {cols.map((c, i) => (
              <th key={i} className={i ? "num" : ""}>
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => (
                <td key={j} className={j ? "num mono" : ""}>
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
