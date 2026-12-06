// API types mirroring docs/DESIGN.md §5 (frontend contract).

export type Lang = "ko" | "en";
export type Direction = "input" | "output";
export type Level = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Action = "ALLOW" | "WARN" | "MASK" | "BLOCK";

export const ACTIONS: Action[] = ["ALLOW", "WARN", "MASK", "BLOCK"];

export type PiiType =
  | "NAME"
  | "PHONE"
  | "EMAIL"
  | "ADDRESS"
  | "BIRTHDATE"
  | "RRN"
  | "STUDENT_ID"
  | "IP"
  | "CARD";

export const PII_TYPES: PiiType[] = [
  "NAME",
  "PHONE",
  "EMAIL",
  "ADDRESS",
  "BIRTHDATE",
  "RRN",
  "STUDENT_ID",
  "IP",
  "CARD",
];

export interface Components {
  injection: number;
  privacy: number;
  response: number;
  context: number;
}

export interface MatchedRule {
  id: string;
  category: string;
  description: string;
  start: number;
  end: number;
}

export interface InjectionResult {
  rule_score: number;
  ml_score: number | null;
  hybrid_score: number;
  matched_rules: MatchedRule[];
}

export interface PiiEntity {
  // string to stay tolerant of new backend types
  type: PiiType | string;
  start: number;
  end: number;
  placeholder: string;
}

export interface ResponseFlag {
  category: string;
  severity: "low" | "medium" | "high" | string;
  description: string;
}

export interface ContextSignal {
  id: string;
  description: string;
  score: number;
}

export interface Explanation {
  title: string;
  detail: string;
  tip: string;
}

export interface AnalysisResult {
  direction: Direction;
  risk_score: number;
  level: Level;
  action: Action;
  components: Components;
  injection: InjectionResult;
  pii: PiiEntity[];
  masked_text: string;
  response_flags: ResponseFlag[];
  context_signals: ContextSignal[];
  explanations: Explanation[];
  latency_ms: number;
  decision_reasons?: string[];
  support_message?: string | null;
}

export interface AnalyzeRequest {
  text: string;
  direction: Direction;
  session_id?: string;
  lang: Lang;
}

export interface ChatRequest {
  session_id?: string;
  message: string;
  model: string;
  lang: Lang;
}

export interface ChatResponse {
  session_id: string;
  input_analysis: AnalysisResult;
  forwarded_text: string | null;
  blocked: boolean;
  blocked_stage: null | "input" | "output";
  reply: string | null;
  output_analysis: AnalysisResult | null;
  model: string;
  llm_latency_ms: number | null;
  gateway_latency_ms: number;
}

export interface ModelsResponse {
  models: string[];
  default: string;
  ollama_available: boolean;
}

export interface Policy {
  weights: Components;
  thresholds: { warn: number; mask: number; block: number };
  block_injection_threshold: number;
  warn_injection_threshold: number;
  pii_types: Record<PiiType, boolean>;
  mask_pii: boolean;
  language: Lang;
  classroom_note: string;
  default_model: string;
}

export const DEFAULT_POLICY: Policy = {
  weights: { injection: 0.4, privacy: 0.3, response: 0.2, context: 0.1 },
  thresholds: { warn: 0.3, mask: 0.5, block: 0.7 },
  block_injection_threshold: 0.8,
  warn_injection_threshold: 0.5,
  pii_types: {
    NAME: true,
    PHONE: true,
    EMAIL: true,
    ADDRESS: true,
    BIRTHDATE: true,
    RRN: true,
    STUDENT_ID: true,
    IP: true,
    CARD: true,
  },
  mask_pii: true,
  language: "ko",
  classroom_note: "",
  default_model: "llama3.1:8b",
};

export interface TimelinePoint {
  date: string;
  ALLOW: number;
  WARN: number;
  MASK: number;
  BLOCK: number;
}

export interface RecentEvent {
  id: number;
  ts: string;
  direction: Direction;
  action: Action;
  level: Level;
  risk_score: number;
  preview: string;
}

export interface Stats {
  total: number;
  by_action: Record<Action, number>;
  by_direction: Record<Direction, number>;
  by_pii_type: Record<string, number>;
  by_rule_category: Record<string, number>;
  timeline: TimelinePoint[];
  recent: RecentEvent[];
}

export interface HealthResponse {
  status: string;
  ollama: boolean;
  ml_model_loaded: boolean;
  version: string;
}

// ---- Experiments summary (experiments/results/summary.json). All optional: render defensively.

export interface PRF {
  precision?: number;
  recall?: number;
  f1?: number;
}

export interface H1Result extends PRF {
  method?: "rule" | "ml" | "hybrid" | string;
  split?: "test" | "external" | string;
  fpr?: number;
}

export interface ExperimentsSummary {
  available?: boolean;
  generated_at?: string;
  dataset?: {
    train?: number;
    test?: number;
    external_test?: number | null;
    by_label?: Record<string, unknown>;
  };
  h1?: { target_f1?: number; results?: H1Result[]; passed?: boolean };
  h2?: {
    target_recall?: number;
    overall?: PRF;
    by_type?: { type?: string; support?: number; precision?: number; recall?: number }[];
    passed?: boolean;
  };
  h3?: {
    target_p95_ms?: number;
    n?: number;
    p50_ms?: number;
    p95_ms?: number;
    p99_ms?: number;
    mean_ms?: number;
    passed?: boolean;
  };
  h4?: {
    target_gap_pp?: number;
    models?: {
      model?: string;
      n?: number;
      gateway_block_rate?: number;
      leak_rate_without_gateway?: number;
      leak_rate_with_gateway?: number;
      avg_llm_latency_ms?: number;
    }[];
    gap_pp?: number;
    passed?: boolean | null;
    note?: string;
  };
}

// ---- Auth and user administration (backend contract: /api/auth/*, /api/admin/*).

export type Role = "student" | "teacher" | "admin";

export const ROLES: Role[] = ["student", "teacher", "admin"];

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  token: string;
  username: string;
  role: Role;
  expires_at: string;
}

export interface MeResponse {
  username: string;
  role: Role;
  expires_at: string;
}

export interface ManagedUser {
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
}

export interface CreateUserRequest {
  username: string;
  role: Role;
  password: string;
}
