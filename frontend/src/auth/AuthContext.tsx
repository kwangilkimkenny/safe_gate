import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, clearToken, getToken, setToken, setUnauthorizedHandler } from "../api/client";
import type { Role } from "../api/types";

export interface AuthUser {
  username: string;
  role: Role;
  expires_at: string;
}

type AuthState =
  | { status: "loading"; user: null }
  | { status: "anon"; user: null }
  | { status: "authed"; user: AuthUser };

interface AuthCtx {
  status: AuthState["status"];
  user: AuthUser | null;
  /** set when the session ended on its own (401 or expiry), cleared on the next login */
  sessionEnded: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);

/** expires_at is an ISO string in the contract; numbers are accepted defensively (seconds or ms). */
function expiryMs(v: string | number | undefined): number | null {
  if (typeof v === "number" && isFinite(v)) return v < 1e12 ? v * 1000 : v;
  if (typeof v === "string") {
    const t = Date.parse(v);
    return isNaN(t) ? null : t;
  }
  return null;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>(() =>
    getToken() ? { status: "loading", user: null } : { status: "anon", user: null },
  );
  const [sessionEnded, setSessionEnded] = useState(false);

  // Any 401 from an authenticated call ends the session.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setState((prev) => {
        if (prev.status === "authed") setSessionEnded(true);
        return { status: "anon", user: null };
      });
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  // Restore the session from the stored token.
  const restoring = state.status === "loading";
  useEffect(() => {
    if (!restoring) return;
    let alive = true;
    api
      .me()
      .then((me) => {
        if (alive) setState({ status: "authed", user: { username: me.username, role: me.role, expires_at: me.expires_at } });
      })
      .catch(() => {
        if (!alive) return;
        clearToken();
        setState({ status: "anon", user: null });
      });
    return () => {
      alive = false;
    };
  }, [restoring]);

  // Drop the session locally when the token's expiry passes.
  const expiresAt = state.status === "authed" ? state.user.expires_at : null;
  useEffect(() => {
    const at = expiryMs(expiresAt ?? undefined);
    if (at === null) return;
    const delay = Math.min(Math.max(at - Date.now(), 0), 2 ** 31 - 1);
    const id = setTimeout(() => {
      clearToken();
      setSessionEnded(true);
      setState({ status: "anon", user: null });
    }, delay);
    return () => clearTimeout(id);
  }, [expiresAt]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await api.login({ username, password });
    setToken(res.token);
    setSessionEnded(false);
    setState({ status: "authed", user: { username: res.username, role: res.role, expires_at: res.expires_at } });
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      /* the local session is cleared regardless */
    }
    clearToken();
    setSessionEnded(false);
    setState({ status: "anon", user: null });
  }, []);

  const value = useMemo<AuthCtx>(
    () => ({ status: state.status, user: state.user, sessionEnded, login, logout }),
    [state, sessionEnded, login, logout],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}
