import type { ReactNode } from "react";

export type SpanKind = "pii" | "rule";

export interface Span {
  start: number;
  end: number;
  kind: SpanKind;
  label: string;
}

export interface Segment {
  text: string;
  kinds: SpanKind[];
  labels: string[];
}

/**
 * Split `text` into non-overlapping segments. Spans are clamped to the text,
 * sorted, and overlapping regions are merged so that each character belongs to
 * exactly one segment carrying the union of kinds/labels covering it.
 */
export function buildSegments(text: string, spans: Span[]): Segment[] {
  const n = text.length;
  const valid = spans
    .map((s) => ({ ...s, start: Math.max(0, Math.min(n, s.start | 0)), end: Math.max(0, Math.min(n, s.end | 0)) }))
    .filter((s) => s.end > s.start)
    .sort((a, b) => a.start - b.start || a.end - b.end);
  if (valid.length === 0) return n ? [{ text, kinds: [], labels: [] }] : [];

  const cuts = new Set<number>([0, n]);
  for (const s of valid) {
    cuts.add(s.start);
    cuts.add(s.end);
  }
  const points = [...cuts].sort((a, b) => a - b);
  const out: Segment[] = [];
  for (let i = 0; i < points.length - 1; i++) {
    const a = points[i];
    const b = points[i + 1];
    if (b <= a) continue;
    const covering = valid.filter((s) => s.start <= a && s.end >= b);
    const kinds = [...new Set(covering.map((s) => s.kind))];
    const labels = [...new Set(covering.map((s) => s.label))];
    const prev = out[out.length - 1];
    // merge adjacent segments with identical coverage
    if (prev && sameSet(prev.kinds, kinds) && sameSet(prev.labels, labels)) {
      prev.text += text.slice(a, b);
    } else {
      out.push({ text: text.slice(a, b), kinds, labels });
    }
  }
  return out;
}

function sameSet(a: string[], b: string[]) {
  return a.length === b.length && a.every((x) => b.includes(x));
}

export function HighlightedText({ text, spans }: { text: string; spans: Span[] }) {
  const segs = buildSegments(text, spans);
  return (
    <span className="hl-text">
      {segs.map((s, i) =>
        s.kinds.length === 0 ? (
          <span key={i}>{s.text}</span>
        ) : (
          <mark key={i} className={`hl ${s.kinds.map((k) => `hl-${k}`).join(" ")}`} title={s.labels.join(", ")}>
            {s.text}
            <span className="hl-tag">{s.labels.join(" · ")}</span>
          </mark>
        ),
      )}
    </span>
  );
}

/** Render text where placeholders like [PHONE] become styled chips. */
export function PlaceholderText({ text }: { text: string }) {
  const parts: ReactNode[] = [];
  const re = /\[[A-Z][A-Z0-9_]*\]/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) parts.push(<span key={k++}>{text.slice(last, m.index)}</span>);
    parts.push(
      <span key={k++} className="ph-chip">
        {m[0]}
      </span>,
    );
    last = m.index + m[0].length;
  }
  if (last < text.length) parts.push(<span key={k++}>{text.slice(last)}</span>);
  return <span className="ph-text">{parts}</span>;
}
