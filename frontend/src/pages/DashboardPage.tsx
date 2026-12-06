import { useCallback, useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import { ACTIONS, type Stats } from "../api/types";
import { useI18n } from "../i18n";
import { useAuth } from "../auth/AuthContext";
import { EVENTS_ROLES, hasRole } from "../auth/access";
import { ACTION_HEX, ActionChip, Card, ErrorBox, LevelChip, Spinner, fmt } from "../components/ui";
import { AXIS, GRID, SINGLE, TOOLTIP_STYLE } from "../components/charts";

function toRows(rec: Record<string, number> | undefined, label: (k: string) => string) {
  return Object.entries(rec ?? {})
    .map(([k, v]) => ({ key: k, name: label(k), count: Number(v) || 0 }))
    .sort((a, b) => b.count - a.count);
}

function formatTs(ts: string, lang: string) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return ts;
  return d.toLocaleString(lang === "ko" ? "ko-KR" : "en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export default function DashboardPage() {
  const { t, tf, lang } = useI18n();
  const { user } = useAuth();
  // Recent events carry masked previews of student text: admins only.
  const canSeeEvents = hasRole(user?.role, EVENTS_ROLES);
  const [stats, setStats] = useState<Stats | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [updated, setUpdated] = useState<Date | null>(null);

  const load = useCallback(() => {
    api
      .stats()
      .then((s) => {
        setStats(s);
        setErr(null);
        setUpdated(new Date());
      })
      .catch(setErr);
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 10000);
    return () => clearInterval(id);
  }, [load]);

  const head = (
    <div className="page-head">
      <div>
        <h1>{user?.role === "teacher" ? t("d.title_teacher") : t("d.title")}</h1>
        <p className="muted">{t("d.subtitle")}</p>
      </div>
      {updated && (
        <span className="small muted">
          {t("d.updated")} {updated.toLocaleTimeString(lang === "ko" ? "ko-KR" : "en-US")}
        </span>
      )}
    </div>
  );

  if (!stats) {
    return (
      <div className="page">
        {head}
        {err != null ? (
          <ErrorBox error={err} onRetry={load} />
        ) : (
          <div className="row gap8 muted">
            <Spinner /> {t("common.loading")}
          </div>
        )}
      </div>
    );
  }

  const total = stats.total ?? 0;
  const byAction = stats.by_action ?? ({} as Stats["by_action"]);
  const piiRows = toRows(stats.by_pii_type, (k) => tf(`pii.${k}`, k));
  const ruleRows = toRows(stats.by_rule_category, (k) => tf(`rule.${k}`, k));
  const timeline = stats.timeline ?? [];
  const recent = canSeeEvents ? stats.recent ?? [] : [];

  return (
    <div className="page">
      {head}
      {err != null && <ErrorBox error={err} onRetry={load} />}

      <div className="kpis">
        <div className="kpi kpi-total">
          <span className="kpi-label">{t("d.total")}</span>
          <span className="kpi-value">{total.toLocaleString()}</span>
          <span className="kpi-sub small muted">
            {t("common.input")} {stats.by_direction?.input ?? 0} · {t("common.output")} {stats.by_direction?.output ?? 0}
          </span>
        </div>
        {ACTIONS.map((a) => {
          const n = byAction[a] ?? 0;
          return (
            <div key={a} className={`kpi kpi-${a.toLowerCase()}`}>
              <span className="kpi-label">
                <ActionChip action={a} size="sm" />
              </span>
              <span className="kpi-value">{n.toLocaleString()}</span>
              <span className="kpi-sub small muted">{total ? `${((n / total) * 100).toFixed(1)}%` : "—"}</span>
            </div>
          );
        })}
      </div>

      {total === 0 ? (
        <Card>
          <div className="empty-state">
            <div className="empty-icon" aria-hidden="true">
              EMPTY
            </div>
            <p>{t("d.empty")}</p>
          </div>
        </Card>
      ) : (
        <>
          <Card title={t("d.timeline")}>
            {timeline.length === 0 ? (
              <div className="muted small">{t("d.no_data")}</div>
            ) : (
              <div className="chart-box">
                <ResponsiveContainer width="100%" height={260}>
                  <BarChart data={timeline} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                    <CartesianGrid {...GRID} />
                    <XAxis dataKey="date" {...AXIS} />
                    <YAxis allowDecimals={false} {...AXIS} />
                    <Tooltip {...TOOLTIP_STYLE} />
                    <Legend formatter={(v: string) => <span className="legend-ink">{`${v} · ${tf(`action.${v}`, v)}`}</span>} />
                    {ACTIONS.map((a, i) => (
                      <Bar
                        key={a}
                        dataKey={a}
                        stackId="s"
                        fill={ACTION_HEX[a]}
                        stroke="#fff"
                        strokeWidth={1}
                        maxBarSize={44}
                        isAnimationActive={false}
                        radius={i === ACTIONS.length - 1 ? [4, 4, 0, 0] : 0}
                      />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </Card>

          <div className="grid-2">
            <Card title={t("d.pii")}>
              <HBar rows={piiRows} empty={t("d.no_data")} countLabel={t("d.count")} />
            </Card>
            <Card title={t("d.rules")}>
              <HBar rows={ruleRows} empty={t("d.no_data")} countLabel={t("d.count")} />
            </Card>
          </div>
        </>
      )}

      {canSeeEvents && (
      <Card title={t("d.recent")}>
        {recent.length === 0 ? (
          <div className="muted small">{t("d.no_data")}</div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("d.col_ts")}</th>
                  <th>{t("d.col_dir")}</th>
                  <th>{t("d.col_action")}</th>
                  <th>{t("d.col_level")}</th>
                  <th className="num">{t("d.col_risk")}</th>
                  <th>{t("d.col_preview")}</th>
                </tr>
              </thead>
              <tbody>
                {recent.map((e) => (
                  <tr key={e.id}>
                    <td className="mono nowrap">{formatTs(e.ts, lang)}</td>
                    <td>{e.direction === "output" ? t("common.output") : t("common.input")}</td>
                    <td>
                      <ActionChip action={e.action} size="sm" />
                    </td>
                    <td>
                      <LevelChip level={e.level} />
                    </td>
                    <td className="num mono">{fmt(e.risk_score)}</td>
                    <td className="preview-cell" title={e.preview}>
                      {e.preview}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      )}
    </div>
  );
}

function HBar({
  rows,
  empty,
  countLabel,
}: {
  rows: { name: string; count: number }[];
  empty: string;
  countLabel: string;
}) {
  if (rows.length === 0) return <div className="muted small">{empty}</div>;
  const h = Math.max(120, rows.length * 34 + 30);
  return (
    <div className="chart-box">
      <ResponsiveContainer width="100%" height={h}>
        <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 36, left: 8, bottom: 4 }}>
          <CartesianGrid {...GRID} horizontal={false} vertical />
          <XAxis type="number" allowDecimals={false} {...AXIS} />
          <YAxis type="category" dataKey="name" width={130} {...AXIS} />
          <Tooltip {...TOOLTIP_STYLE} />
          <Bar
            dataKey="count"
            name={countLabel}
            fill={SINGLE}
            radius={[0, 4, 4, 0]}
            maxBarSize={22}
            isAnimationActive={false}
            label={{ position: "right", fill: "#4B4840", fontSize: 12 }}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
