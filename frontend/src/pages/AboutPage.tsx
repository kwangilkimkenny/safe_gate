import { useI18n, type I18nKey } from "../i18n";
import { Card, SafeGateMark } from "../components/ui";

const STEPS: [I18nKey, I18nKey][] = [
  ["a.s1t", "a.s1d"],
  ["a.s2t", "a.s2d"],
  ["a.s3t", "a.s3d"],
  ["a.s4t", "a.s4d"],
];

const PRINCIPLES: [I18nKey, I18nKey, string][] = [
  ["a.p1t", "a.p1d", "P-01"],
  ["a.p2t", "a.p2d", "P-02"],
  ["a.p3t", "a.p3d", "P-03"],
];

export default function AboutPage() {
  const { t } = useI18n();
  return (
    <div className="page about">
      <div className="hero">
        <div className="hero-icon">
          <SafeGateMark size={64} />
        </div>
        <div>
          <h1>{t("a.title")}</h1>
          <p className="lead">{t("a.mission")}</p>
        </div>
      </div>

      <h2 className="h2">{t("a.how")}</h2>
      <ol className="flow">
        {STEPS.map(([ti, de], i) => (
          <li key={ti} className="flow-step">
            <div className="flow-num" aria-hidden="true">
              {i + 1}
            </div>
            <div className="flow-title">{t(ti).replace(/^\d+\.\s*/, "")}</div>
            <div className="small">{t(de)}</div>
          </li>
        ))}
      </ol>
      <div className="chips-row" aria-label="actions">
        <span className="chip chip-md chip-allow">ALLOW</span>
        <span className="arrow" aria-hidden="true">→</span>
        <span className="chip chip-md chip-warn">WARN</span>
        <span className="arrow" aria-hidden="true">→</span>
        <span className="chip chip-md chip-mask">MASK</span>
        <span className="arrow" aria-hidden="true">→</span>
        <span className="chip chip-md chip-block">BLOCK</span>
      </div>

      <h2 className="h2">{t("a.privacy")}</h2>
      <div className="grid-3">
        {PRINCIPLES.map(([ti, de, icon]) => (
          <Card key={ti}>
            <div className="principle-icon" aria-hidden="true">
              {icon}
            </div>
            <h3 className="principle-title">{t(ti)}</h3>
            <p className="small">{t(de)}</p>
          </Card>
        ))}
      </div>

      <p className="ai-note small">{t("a.ai_note")}</p>
    </div>
  );
}
