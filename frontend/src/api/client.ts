import type {
  AnalysisResult,
  AnalyzeRequest,
  ChatRequest,
  ChatResponse,
  CreateUserRequest,
  ExperimentsSummary,
  HealthResponse,
  LoginRequest,
  LoginResponse,
  ManagedUser,
  MeResponse,
  ModelsResponse,
  Policy,
  Stats,
} from "./types";

export class ApiError extends Error {
  status: number;
  /** true when the backend could not be reached at all (down / proxy error) */
  network: boolean;
  constructor(message: string, status: number, network = false) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.network = network;
  }
}

export function isForbidden(e: unknown): boolean {
  return e instanceof ApiError && e.status === 403;
}

// ---- Session token: sessionStorage only (cleared when the tab closes).

const TOKEN_KEY = "safegate.token";

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  try {
    sessionStorage.setItem(TOKEN_KEY, token);
  } catch {
    /* storage unavailable: the session simply will not survive a reload */
  }
}

export function clearToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}

/** Called when an authenticated call gets 401. The AuthProvider registers this. */
let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  onUnauthorized = fn;
}

const BASE = "/api";

interface RequestOptions extends Omit<RequestInit, "headers"> {
  headers?: Record<string, string>;
  /** false for login: a 401 there means bad credentials, not an ended session */
  auth?: boolean;
}

async function request<T>(path: string, init: RequestOptions = {}): Promise<T> {
  const { auth = true, headers: extraHeaders, ...rest } = init;
  const headers: Record<string, string> = { "Content-Type": "application/json", ...(extraHeaders ?? {}) };
  const token = getToken();
  // Every /api call carries the Bearer token except the health probe.
  if (auth && path !== "/health" && token) headers.Authorization = `Bearer ${token}`;

  let res: Response;
  try {
    res = await fetch(BASE + path, { ...rest, headers });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError("network", 0, true);
  }
  if (res.status === 401 && auth) {
    clearToken();
    onUnauthorized?.();
    throw new ApiError("unauthorized", 401);
  }
  // Vite proxy returns 502/504 (or 500 with empty body) when backend is down
  if (res.status === 502 || res.status === 503 || res.status === 504) {
    throw new ApiError("network", res.status, true);
  }
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      if (!res.ok) throw new ApiError(text.slice(0, 200) || res.statusText, res.status, res.status === 500 && !text.trim());
      throw new ApiError("invalid_json", res.status);
    }
  }
  if (!res.ok) {
    const detail =
      data && typeof data === "object" && "detail" in data
        ? JSON.stringify((data as { detail: unknown }).detail)
        : res.statusText;
    throw new ApiError(detail || `HTTP ${res.status}`, res.status, res.status === 500 && !text);
  }
  return data as T;
}

const json = (body: unknown) => JSON.stringify(body);

export const api = {
  health: () => request<HealthResponse>("/health"),
  models: () => request<ModelsResponse>("/models"),
  analyze: (body: AnalyzeRequest, signal?: AbortSignal) =>
    request<AnalysisResult>("/analyze", { method: "POST", body: json(body), signal }),
  chat: (body: ChatRequest) => request<ChatResponse>("/chat", { method: "POST", body: json(body) }),
  getPolicy: () => request<Policy>("/policy"),
  putPolicy: (p: Policy) => request<Policy>("/policy", { method: "PUT", body: json(p) }),
  stats: () => request<Stats>("/stats"),
  experiments: () => request<ExperimentsSummary>("/experiments"),

  // auth
  login: (body: LoginRequest) => request<LoginResponse>("/auth/login", { method: "POST", body: json(body), auth: false }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  me: () => request<MeResponse>("/auth/me"),

  // admin
  adminListUsers: () => request<ManagedUser[]>("/admin/users"),
  adminCreateUser: (body: CreateUserRequest) => request<void>("/admin/users", { method: "POST", body: json(body) }),
  adminSetPassword: (username: string, password: string) =>
    request<void>(`/admin/users/${encodeURIComponent(username)}/password`, { method: "POST", body: json({ password }) }),
  adminSetDisabled: (username: string, disabled: boolean) =>
    request<void>(`/admin/users/${encodeURIComponent(username)}/disabled`, { method: "POST", body: json({ disabled }) }),
};

export function isAbort(e: unknown): boolean {
  return e instanceof Error && e.name === "AbortError";
}
