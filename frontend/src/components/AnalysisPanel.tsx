import type { AnalysisResult, Policy } from "../api/types";
import { useI18n } from "../i18n";
import { ActionChip, Bar, LevelChip, clamp01, fmt, ms } from "./ui";

type Thresholds = Policy["thresholds"];

export function RiskGauge({ score, thresholds }: { score: number; thresholds: Thresholds }) {
  const { t } = useI18n();
  const v = clamp01(score);
  const { warn, mask, block } = thresholds;
  const zones = [
    { from: 0, to: warn, cls: "allow" },
    { from: warn, to: mask, cls: "warn" },
    { from: mask, to: block, cls: "mask" },
    { from: block, to: 1, cls: "block" },
  ];
  return (
    <div className="gauge">
      <div className="gauge-head">
        <span className="muted small">{t("panel.risk")}</span>
        <span className="gauge-score mono">{fmt(score)}</span>
      </div>
      <div
        className="gauge-track"
        role="meter"
        aria-label={t("panel.risk")}
        aria-valuemin={0}
        aria-valuemax={1}
        aria-valuenow={v}
      >
        {zones.map((z) => (
          <div
            key={z.cls}
            className={`gauge-zone zone-${z.cls}`}
            style={{ left: `${clamp01(z.from) * 100}%`, width: `${Math.max(0, clamp01(z.to) - clamp01(z.from)) * 100}%` }}
          />
        ))}
        {[warn, mask, block].map((th, i) => (
          <div key={i} className="gauge-tick" style={{ left: `${clamp01(th) * 100}%` }}>
            <span className="gauge-tick-label mono">{fmt(th)}</span>
          </div>
        ))}
        <div className="gauge-needle" style={{ left: `${v * 100}%` }} />
      </div>
      <div className="gauge-legend small muted">
        <span>ALLOW</span>
        <span>WARN</span>
        <span>MASK</span>
        <span>BLOCK</span>
      </div>
    </div>
  );
}

export function AnalysisDetails({
  a,
  thresholds,
  gatewayMs,
  llmMs,
}: {
  a: AnalysisResult;
  thresholds: Thresholds;
  gatewayMs?: number;
  llmMs?: number;
}) {
  const { t, tf } = useI18n();
  const comps = a.components ?? { injection: 0, privacy: 0, response: 0, context: 0 };
  const inj = a.injection;
  const pii = a.pii ?? [];
  const ctx = a.context_signals ?? [];
  const flags = a.response_flags ?? [];
  const exps = a.explanations ?? [];

  return (
    <div className="analysis">
      <div className="analysis-top">
        <ActionChip action={a.action} size="lg" />
        <LevelChip level={a.level} />
      </div>
      <RiskGauge score={a.risk_score} thresholds={thresholds} />
      <DecisionReasons reasons={a.decision_reasons} />

      {exps.length > 0 && (
        <div className="section">
          <h3 className="section-title">{t("panel.explanations")}</h3>
          {exps.map((e, i) => (
            <div key={i} className={`explain explain-${a.action.toLowerCase()}`}>
              <div className="explain-title">{e.title}</div>
              {e.detail && <div className="explain-detail">{e.detail}</div>}
              {e.tip && (
                <div className="explain-tip">
                  <strong>{t("panel.tip")}:</strong> {e.tip}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      <div className="section">
        <h3 className="section-title">{t("panel.components")}</h3>
        <Bar label={t("comp.injection")} value={comps.injection} color="var(--block)" />
        <Bar label={t("comp.privacy")} value={comps.privacy} color="var(--mask)" />
        <Bar label={t("comp.response")} value={comps.response} color="var(--warn)" />
        <Bar label={t("comp.context")} value={comps.context} color="var(--teal)" />
      </div>

      {inj && (
        <div className="section">
          <h3 className="section-title">{t("panel.injection")}</h3>
          <div className="stat-trio">
            <div>
              <span className="muted small">{t("panel.rule")}</span>
              <strong className="mono">{fmt(inj.rule_score)}</strong>
            </div>
            <div>
              <span className="muted small">{t("panel.ml")}</span>
              <strong className="mono">{fmt(inj.ml_score)}</strong>
            </div>
            <div>
              <span className="muted small">{t("panel.hybrid")}</span>
              <strong className="mono">{fmt(inj.hybrid_score)}</strong>
            </div>
          </div>
          {(inj.matched_rules ?? []).length > 0 && (
            <>
              <div className="small muted mt8">{t("panel.matched")}</div>
              <ul className="plain-list">
                {inj.matched_rules.map((r, i) => (
                  <li key={`${r.id}-${i}`}>
                    <code className="tag tag-rule">{r.id}</code> <span className="small muted">{r.category}</span>
                    {r.description && <div className="small">{r.description}</div>}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}

      <div className="section">
        <h3 className="section-title">{t("panel.pii")}</h3>
        {pii.length === 0 ? (
          <div className="small muted">{t("common.none")}</div>
        ) : (
          <div className="tag-wrap">
            {pii.map((p, i) => (
              <span key={i} className="tag tag-pii">
                {tf(`pii.${p.type}`, p.type)} <span className="mono">{p.placeholder}</span>
              </span>
            ))}
          </div>
        )}
      </div>

      {ctx.length > 0 && (
        <div className="section">
          <h3 className="section-title">{t("panel.context")}</h3>
          <ul className="plain-list">
            {ctx.map((c, i) => (
              <li key={i}>
                <code className="tag">{c.id}</code> <span className="mono small">{fmt(c.score)}</span>
                {c.description && <div className="small">{c.description}</div>}
              </li>
            ))}
          </ul>
        </div>
      )}

      {flags.length > 0 && (
        <div className="section">
          <h3 className="section-title">{t("panel.flags")}</h3>
          <ul className="plain-list">
            {flags.map((f, i) => (
              <li key={i}>
                <code className={`tag sev-${f.severity}`}>{f.category}</code>{" "}
                <span className="small muted">{f.severity}</span>
                {f.description && <div className="small">{f.description}</div>}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="section">
        <h3 className="section-title">{t("panel.latency")}</h3>
        <div className="stat-trio">
          <div>
            <span className="muted small">{t("panel.analysis")}</span>
            <strong className="mono">{ms(a.latency_ms)}</strong>
          </div>
          {gatewayMs !== undefined && (
            <div>
              <span className="muted small">{t("panel.gateway")}</span>
              <strong className="mono">{ms(gatewayMs)}</strong>
            </div>
          )}
          {llmMs !== undefined && (
            <div>
              <span className="muted small">{t("panel.llm")}</span>
              <strong className="mono">{ms(llmMs)}</strong>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

const REASON_TEXT: Record<string, [string, string]> = {
  "pii:MASK": ["개인정보가 있어 최소 '가림'을 적용했어요", "Personal info found, so at least MASK applies"],
  "pii:WARN": ["개인정보가 있어 '주의'를 표시했어요 (교사 설정: 가림 끔)", "Personal info found; WARN because masking is off"],
  "injection:BLOCK": ["인젝션 점수가 즉시 차단 기준 이상이라 '차단'했어요", "Injection score is above the immediate-block threshold"],
  "injection:WARN": ["인젝션 의심 점수가 경고 기준 이상이라 '주의'로 표시하고 데이터로만 전달했어요", "Injection score is above the warning threshold; sent as data only"],
  "context:WARN": ["붙여넣은 글 속 숨은 지시 때문에 '주의'를 적용했어요", "Hidden instruction in pasted text, so WARN applies"],
  "mask->warn:no_pii": ["가릴 개인정보가 없어 '가림' 대신 '주의'로 조정했어요", "Nothing to mask, so MASK became WARN"],
};

function reasonText(r: string, li: number): string | null {
  if (r.startsWith("threshold:")) return null;
  if (REASON_TEXT[r]) return REASON_TEXT[r][li];
  const m = r.match(/^content:([a-z_]+):(BLOCK|WARN)$/);
  if (m) {
    return li === 0
      ? `주의가 필요한 내용(${m[1]})이라 '${m[2] === "BLOCK" ? "차단" : "주의"}'을 적용했어요`
      : `Sensitive content (${m[1]}), so ${m[2]} applies`;
  }
  return r;
}

/** Explains why the final action can differ from the zone the risk score falls in. */
function DecisionReasons({ reasons }: { reasons?: string[] }) {
  const { lang } = useI18n();
  const li = lang === "ko" ? 0 : 1;
  const lines = (reasons ?? []).map((r) => reasonText(r, li)).filter((x): x is string => !!x);
  if (lines.length === 0) return null;
  return (
    <div className="decision-reasons small">
      <div className="muted">{li === 0 ? "정책 보정 규칙 (위험도 점수와 함께 적용)" : "Policy rules (applied together with the risk score)"}</div>
      <ul>
        {lines.map((l, i) => (
          <li key={i}>{l}</li>
        ))}
      </ul>
    </div>
  );
}
