import { useState, type FormEvent } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { ApiError } from "../api/client";
import { useI18n } from "../i18n";
import { SafeGateMark } from "../components/ui";
import { useAuth } from "../auth/AuthContext";

export default function LoginPage() {
  const { t, lang, setLang } = useI18n();
  const { status, login, sessionEnded } = useAuth();
  const location = useLocation();
  const requested = (location.state as { from?: string } | null)?.from ?? "/";
  // never bounce back to the login page itself
  const from = requested.startsWith("/login") ? "/" : requested;

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (status === "authed") return <Navigate to={from} replace />;

  const errorText = (e: unknown): string => {
    if (e instanceof ApiError) {
      if (e.network) return t("err.network");
      if (e.status === 401) return t("auth.err_invalid");
      if (e.status === 403) return t("auth.forbidden");
      if (e.status === 429) return t("auth.err_rate");
    }
    return t("err.generic");
  };

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy) return;
    if (!username.trim() || !password) {
      setError(t("auth.err_required"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await login(username.trim(), password);
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };

  return (
    <div className="auth-page">
      <header className="topbar">
        <div className="topbar-inner">
          <span className="brand">
            <SafeGateMark size={30} />
            <span className="brand-name">
              SafeGate <span className="brand-edu">EDU</span>
            </span>
          </span>
          <span className="grow" />
          <button
            className="btn btn-ghost btn-sm lang-btn"
            onClick={() => setLang(lang === "ko" ? "en" : "ko")}
            aria-label="Switch language"
          >
            {t("lang.toggle")}
          </button>
        </div>
      </header>

      <main className="auth-main">
        <section className="card auth-card" aria-labelledby="login-title">
          <div className="auth-head">
            <SafeGateMark size={44} />
            <div>
              <h1 id="login-title">{t("auth.login_title")}</h1>
              <p className="muted small">{t("auth.subtitle")}</p>
            </div>
          </div>

          {sessionEnded && !error && (
            <div className="banner banner-warn" role="status">
              {t("auth.session_ended")}
            </div>
          )}

          <form className="auth-form" onSubmit={(e) => void submit(e)} noValidate>
            <label className="field">
              <span>{t("auth.username")}</span>
              <input
                type="text"
                name="username"
                autoComplete="username"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                autoFocus
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "login-error" : undefined}
              />
            </label>
            <label className="field">
              <span>{t("auth.password")}</span>
              <input
                type="password"
                name="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "login-error" : undefined}
              />
            </label>

            {error && (
              <div id="login-error" className="error-box" role="alert">
                <span className="error-icon" aria-hidden="true">
                  !
                </span>
                <div className="grow">{error}</div>
              </div>
            )}

            <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
              {busy ? t("auth.submitting") : t("auth.submit")}
            </button>
          </form>

          <p className="auth-note small muted">{t("auth.note")}</p>
        </section>
      </main>

      <footer className="footer">SafeGate EDU · Conrad Challenge 2026 · Cyber-Technology &amp; Security</footer>
    </div>
  );
}
