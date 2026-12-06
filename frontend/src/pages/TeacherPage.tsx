import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import { DEFAULT_POLICY, PII_TYPES, type Components, type Lang, type Policy } from "../api/types";
import { useI18n } from "../i18n";
import { Card, ErrorBox, Spinner, Toast, type ToastMsg } from "../components/ui";

function clonePolicy(p: Policy): Policy {
  return JSON.parse(JSON.stringify(p)) as Policy;
}

/** Fill missing fields from defaults so a partial backend response never crashes the form. */
function withDefaults(p: Partial<Policy> | null | undefined): Policy {
  const d = clonePolicy(DEFAULT_POLICY);
  if (!p) return d;
  return {
    ...d,
    ...p,
    weights: { ...d.weights, ...(p.weights ?? {}) },
    thresholds: { ...d.thresholds, ...(p.thresholds ?? {}) },
    pii_types: { ...d.pii_types, ...(p.pii_types ?? {}) },
    classroom_note: p.classroom_note ?? "",
  };
}

function Slider({
  id,
  label,
  value,
  onChange,
  min = 0,
  max = 1,
  step = 0.01,
  hint,
}: {
  id: string;
  label: string;
  value: number;
  onChange: (v: number) => void;
  min?: number;
  max?: number;
  step?: number;
  hint?: string;
}) {
  return (
    <div className="slider">
      <div className="slider-head">
        <label htmlFor={id}>{label}</label>
        <span className="mono slider-val">{value.toFixed(2)}</span>
      </div>
      <input
        id={id}
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
      />
      {hint && <div className="small muted">{hint}</div>}
    </div>
  );
}

export default function TeacherPage() {
  const { t, tf, setLang } = useI18n();
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [models, setModels] = useState<string[]>([]);
  const [err, setErr] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<ToastMsg | null>(null);
  const closeToast = useCallback(() => setToast(null), []);

  const load = useCallback(() => {
    setErr(null);
    api
      .getPolicy()
      .then((p) => setPolicy(withDefaults(p)))
      .catch(setErr);
    api
      .models()
      .then((m) => setModels(m.models ?? []))
      .catch(() => undefined);
  }, []);
  useEffect(load, [load]);

  if (err != null && !policy) return <ErrorBox error={err} onRetry={load} />;
  if (!policy)
    return (
      <div className="row gap8 muted">
        <Spinner /> {t("common.loading")}
      </div>
    );

  const w = policy.weights;
  const sum = w.injection + w.privacy + w.response + w.context;
  const sumOk = Math.abs(sum - 1) < 0.005;
  const th = policy.thresholds;
  const thOk = th.warn < th.mask && th.mask < th.block;

  const setW = (k: keyof Components, v: number) => setPolicy({ ...policy, weights: { ...w, [k]: v } });
  const setTh = (k: keyof Policy["thresholds"], v: number) =>
    setPolicy({ ...policy, thresholds: { ...th, [k]: v } });

  const normalize = () => {
    if (sum <= 0) return;
    const r = (x: number) => Math.round((x / sum) * 100) / 100;
    const n = { injection: r(w.injection), privacy: r(w.privacy), response: r(w.response), context: r(w.context) };
    // absorb rounding drift into the largest weight
    const drift = Math.round((1 - (n.injection + n.privacy + n.response + n.context)) * 100) / 100;
    const big = (Object.keys(n) as (keyof Components)[]).reduce((a, b) => (n[a] >= n[b] ? a : b));
    n[big] = Math.round((n[big] + drift) * 100) / 100;
    setPolicy({ ...policy, weights: n });
  };

  const save = async () => {
    if (!thOk) {
      setToast({ kind: "err", text: t("t.th_invalid") });
      return;
    }
    setSaving(true);
    try {
      const res = await api.putPolicy(policy);
      // Backend should echo the stored policy; tolerate an empty/partial body.
      if (res && typeof res === "object" && "weights" in res) setPolicy(withDefaults(res));
      setToast({ kind: "ok", text: t("t.saved") });
    } catch (e) {
      setToast({ kind: "err", text: `${t("t.save_failed")}: ${e instanceof Error ? e.message : String(e)}` });
    } finally {
      setSaving(false);
    }
  };

  const reset = () => {
    setPolicy({ ...clonePolicy(DEFAULT_POLICY), default_model: policy.default_model || DEFAULT_POLICY.default_model });
    setToast({ kind: "ok", text: t("t.reset_done") });
  };

  const modelOptions = models.includes(policy.default_model) || !policy.default_model ? models : [policy.default_model, ...models];

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("t.title")}</h1>
          <p className="muted">{t("t.subtitle")}</p>
        </div>
        <div className="row gap8">
          <button className="btn btn-ghost" onClick={reset} disabled={saving}>
            {t("t.reset")}
          </button>
          <button className="btn btn-primary" onClick={() => void save()} disabled={saving || !thOk}>
            {saving ? t("t.saving") : t("t.save")}
          </button>
        </div>
      </div>

      <div className="grid-2">
        <Card
          title={t("t.weights")}
          right={
            <span className={`sum-badge ${sumOk ? "ok" : "bad"}`}>
              {t("t.weights_sum")} <span className="mono">{sum.toFixed(2)}</span>
            </span>
          }
        >
          {(["injection", "privacy", "response", "context"] as const).map((k) => (
            <Slider key={k} id={`w-${k}`} label={t(`comp.${k}`)} value={w[k]} onChange={(v) => setW(k, v)} />
          ))}
          <div className="row gap8 mt8">
            <span className={`small ${sumOk ? "muted" : "text-warn"}`}>{t("t.weights_hint")}</span>
            <span className="grow" />
            <button className="btn btn-ghost btn-sm" onClick={normalize} disabled={sumOk || sum <= 0}>
              {t("t.normalize")}
            </button>
          </div>
        </Card>

        <Card title={t("t.thresholds")}>
          <div className="th-preview" aria-hidden="true">
            <div className="zone-allow" style={{ width: `${th.warn * 100}%` }} />
            <div className="zone-warn" style={{ width: `${Math.max(0, th.mask - th.warn) * 100}%` }} />
            <div className="zone-mask" style={{ width: `${Math.max(0, th.block - th.mask) * 100}%` }} />
            <div className="zone-block" style={{ width: `${Math.max(0, 1 - th.block) * 100}%` }} />
          </div>
          <Slider id="th-warn" label={t("t.th_warn")} value={th.warn} onChange={(v) => setTh("warn", v)} />
          <Slider id="th-mask" label={t("t.th_mask")} value={th.mask} onChange={(v) => setTh("mask", v)} />
          <Slider id="th-block" label={t("t.th_block")} value={th.block} onChange={(v) => setTh("block", v)} />
          {!thOk && (
            <div className="error-inline" role="alert">
              {t("t.th_invalid")}
            </div>
          )}
          <hr />
          <Slider
            id="bit"
            label={t("t.bit")}
            value={policy.block_injection_threshold}
            onChange={(v) => setPolicy({ ...policy, block_injection_threshold: v })}
            hint={t("t.bit_hint")}
          />
          <Slider
            id="wit"
            label={t("t.wit")}
            value={policy.warn_injection_threshold ?? 0.5}
            onChange={(v) => setPolicy({ ...policy, warn_injection_threshold: v })}
            hint={t("t.wit_hint")}
          />
        </Card>

        <Card title={t("t.pii_types")}>
          <div className="toggle-grid">
            {PII_TYPES.map((k) => (
              <label key={k} className="toggle">
                <input
                  type="checkbox"
                  checked={!!policy.pii_types[k]}
                  onChange={(e) => setPolicy({ ...policy, pii_types: { ...policy.pii_types, [k]: e.target.checked } })}
                />
                <span>
                  {tf(`pii.${k}`, k)} <span className="mono small muted">{k}</span>
                </span>
              </label>
            ))}
          </div>
          <hr />
          <label className="toggle toggle-strong">
            <input
              type="checkbox"
              checked={policy.mask_pii}
              onChange={(e) => setPolicy({ ...policy, mask_pii: e.target.checked })}
            />
            <span>{t("t.mask_pii")}</span>
          </label>
        </Card>

        <Card title={t("t.general")}>
          <div className="form-grid">
            <label className="field">
              <span>{t("t.language")}</span>
              <select
                value={policy.language}
                onChange={(e) => {
                  const l = e.target.value as Lang;
                  setPolicy({ ...policy, language: l });
                  setLang(l);
                }}
              >
                <option value="ko">한국어 (ko)</option>
                <option value="en">English (en)</option>
              </select>
            </label>
            <label className="field">
              <span>{t("t.default_model")}</span>
              <select
                value={policy.default_model}
                onChange={(e) => setPolicy({ ...policy, default_model: e.target.value })}
              >
                {modelOptions.length === 0 && <option value={policy.default_model}>{policy.default_model || "—"}</option>}
                {modelOptions.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>
            <label className="field field-wide">
              <span>{t("t.note")}</span>
              <textarea
                rows={4}
                value={policy.classroom_note}
                placeholder={t("t.note_ph")}
                onChange={(e) => setPolicy({ ...policy, classroom_note: e.target.value })}
              />
            </label>
          </div>
        </Card>
      </div>
      <Toast toast={toast} onClose={closeToast} />
    </div>
  );
}
