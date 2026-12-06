import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { ROLES, type ManagedUser, type Role } from "../api/types";
import { useI18n, type I18nKey } from "../i18n";
import { Card, ErrorBox, Spinner, Toast, type ToastMsg } from "../components/ui";

const MIN_PASSWORD = 10;

function passwordError(pw: string, confirm: string, t: (k: I18nKey) => string): string | null {
  if (pw.length < MIN_PASSWORD) return t("au.pw_min");
  if (pw !== confirm) return t("au.pw_mismatch");
  return null;
}

/** Map an API failure to text. `conflict` is the message used for a 409 on this action. */
function actionError(e: unknown, t: (k: I18nKey) => string, conflict?: I18nKey): string {
  if (e instanceof ApiError) {
    if (e.status === 403) return t("auth.forbidden");
    if (e.status === 409 && conflict) return t(conflict);
    if (e.network) return t("err.network");
    return `${t("err.generic")}: ${e.message}`;
  }
  return t("err.generic");
}

function formatDate(v: string): string {
  const d = new Date(v);
  if (isNaN(d.getTime())) return v;
  return d.toLocaleString("sv-SE", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export default function AdminUsersPage() {
  const { t } = useI18n();
  const [users, setUsers] = useState<ManagedUser[] | null>(null);
  const [loadErr, setLoadErr] = useState<unknown>(null);
  const [toast, setToast] = useState<ToastMsg | null>(null);
  const closeToast = useCallback(() => setToast(null), []);

  // create form
  const [cUser, setCUser] = useState("");
  const [cRole, setCRole] = useState<Role>("student");
  const [cPw, setCPw] = useState("");
  const [cPw2, setCPw2] = useState("");
  const [cBusy, setCBusy] = useState(false);
  const [cErr, setCErr] = useState<string | null>(null);

  // inline reset-password form (one open at a time)
  const [resetFor, setResetFor] = useState<string | null>(null);
  const [rPw, setRPw] = useState("");
  const [rPw2, setRPw2] = useState("");
  const [rBusy, setRBusy] = useState(false);
  const [rErr, setRErr] = useState<string | null>(null);

  const [toggling, setToggling] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoadErr(null);
    api
      .adminListUsers()
      .then((list) => setUsers(Array.isArray(list) ? list : []))
      .catch(setLoadErr);
  }, []);
  useEffect(load, [load]);

  const createUser = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const username = cUser.trim();
    if (!username) return setCErr(t("au.username_required"));
    const pwErr = passwordError(cPw, cPw2, t);
    if (pwErr) return setCErr(pwErr);
    setCBusy(true);
    setCErr(null);
    try {
      await api.adminCreateUser({ username, role: cRole, password: cPw });
      setToast({ kind: "ok", text: t("au.created") });
      setCUser("");
      setCPw("");
      setCPw2("");
      setCRole("student");
      load();
    } catch (err) {
      setCErr(actionError(err, t, "au.err_exists"));
    } finally {
      setCBusy(false);
    }
  };

  const openReset = (username: string) => {
    setResetFor(username);
    setRPw("");
    setRPw2("");
    setRErr(null);
  };

  const resetPassword = async (e: FormEvent<HTMLFormElement>, username: string) => {
    e.preventDefault();
    const pwErr = passwordError(rPw, rPw2, t);
    if (pwErr) return setRErr(pwErr);
    setRBusy(true);
    setRErr(null);
    try {
      await api.adminSetPassword(username, rPw);
      setResetFor(null);
      setToast({ kind: "ok", text: t("au.pw_reset_done") });
    } catch (err) {
      setRErr(actionError(err, t));
    } finally {
      setRBusy(false);
    }
  };

  const toggleDisabled = async (u: ManagedUser) => {
    setToggling(u.username);
    try {
      await api.adminSetDisabled(u.username, !u.disabled);
      setToast({ kind: "ok", text: t("au.status_updated") });
      load();
    } catch (err) {
      setToast({ kind: "err", text: actionError(err, t) });
    } finally {
      setToggling(null);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("au.title")}</h1>
          <p className="muted">{t("au.subtitle")}</p>
        </div>
      </div>

      {loadErr != null && <ErrorBox error={loadErr} onRetry={load} />}

      <div className="admin-grid">
        <Card title={t("au.create")} className="admin-create">
          <form className="auth-form" onSubmit={(e) => void createUser(e)} noValidate>
            <label className="field">
              <span>{t("auth.username")}</span>
              <input
                type="text"
                name="new-username"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                value={cUser}
                onChange={(e) => setCUser(e.target.value)}
              />
            </label>
            <label className="field">
              <span>{t("au.role")}</span>
              <select value={cRole} onChange={(e) => setCRole(e.target.value as Role)}>
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {t(`role.${r}`)} ({r})
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>{t("au.password_initial")}</span>
              <input
                type="password"
                name="new-password"
                autoComplete="new-password"
                value={cPw}
                onChange={(e) => setCPw(e.target.value)}
                aria-describedby="pw-hint"
              />
            </label>
            <label className="field">
              <span>{t("au.password_confirm")}</span>
              <input
                type="password"
                name="new-password-confirm"
                autoComplete="new-password"
                value={cPw2}
                onChange={(e) => setCPw2(e.target.value)}
              />
            </label>
            <p id="pw-hint" className="small muted">{t("au.pw_hint")}</p>
            {cErr && (
              <div className="error-box" role="alert">
                <span className="error-icon" aria-hidden="true">!</span>
                <div className="grow">{cErr}</div>
              </div>
            )}
            <div>
              <button type="submit" className="btn btn-primary" disabled={cBusy}>
                {cBusy ? t("au.creating") : t("au.create_submit")}
              </button>
            </div>
          </form>
        </Card>

        <Card title={t("au.list")}>
          {users === null ? (
            loadErr == null && (
              <div className="row gap8 muted">
                <Spinner /> {t("common.loading")}
              </div>
            )
          ) : users.length === 0 ? (
            <div className="muted small">{t("au.empty")}</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>{t("au.col_user")}</th>
                    <th>{t("au.col_role")}</th>
                    <th>{t("au.col_status")}</th>
                    <th>{t("au.col_created")}</th>
                    <th>{t("au.col_actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <UserRows
                      key={u.username}
                      user={u}
                      resetOpen={resetFor === u.username}
                      rPw={rPw}
                      rPw2={rPw2}
                      rBusy={rBusy}
                      rErr={rErr}
                      toggling={toggling === u.username}
                      onOpenReset={() => openReset(u.username)}
                      onCancelReset={() => setResetFor(null)}
                      onRPw={setRPw}
                      onRPw2={setRPw2}
                      onSubmitReset={(e) => void resetPassword(e, u.username)}
                      onToggle={() => void toggleDisabled(u)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Toast toast={toast} onClose={closeToast} />
    </div>
  );
}

function UserRows(props: {
  user: ManagedUser;
  resetOpen: boolean;
  rPw: string;
  rPw2: string;
  rBusy: boolean;
  rErr: string | null;
  toggling: boolean;
  onOpenReset: () => void;
  onCancelReset: () => void;
  onRPw: (v: string) => void;
  onRPw2: (v: string) => void;
  onSubmitReset: (e: FormEvent<HTMLFormElement>) => void;
  onToggle: () => void;
}) {
  const { t } = useI18n();
  const { user: u } = props;
  return (
    <>
      <tr>
        <td className="mono">{u.username}</td>
        <td>
          <span className={`role-chip role-${u.role}`}>{t(`role.${u.role}`)}</span>
        </td>
        <td>
          <span className={`status-chip ${u.disabled ? "status-off" : "status-on"}`}>
            {u.disabled ? t("au.disabled") : t("au.active")}
          </span>
        </td>
        <td className="mono nowrap small">{formatDate(u.created_at)}</td>
        <td>
          <div className="row gap8 wrap">
            <button className="btn btn-ghost btn-sm" onClick={props.onOpenReset} aria-expanded={props.resetOpen}>
              {t("au.reset_pw")}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={props.onToggle} disabled={props.toggling}>
              {u.disabled ? t("au.enable") : t("au.disable")}
            </button>
          </div>
        </td>
      </tr>
      {props.resetOpen && (
        <tr className="reset-row">
          <td colSpan={5}>
            <form className="inline-form" onSubmit={props.onSubmitReset} noValidate>
              <label className="field">
                <span>{t("au.password_new")}</span>
                <input
                  type="password"
                  name="reset-password"
                  autoComplete="new-password"
                  value={props.rPw}
                  onChange={(e) => props.onRPw(e.target.value)}
                  autoFocus
                />
              </label>
              <label className="field">
                <span>{t("au.password_confirm")}</span>
                <input
                  type="password"
                  name="reset-password-confirm"
                  autoComplete="new-password"
                  value={props.rPw2}
                  onChange={(e) => props.onRPw2(e.target.value)}
                />
              </label>
              <div className="row gap8">
                <button type="submit" className="btn btn-primary btn-sm" disabled={props.rBusy}>
                  {props.rBusy ? t("au.creating") : t("au.reset_submit")}
                </button>
                <button type="button" className="btn btn-ghost btn-sm" onClick={props.onCancelReset}>
                  {t("au.cancel")}
                </button>
              </div>
              {props.rErr && (
                <div className="error-box inline-error" role="alert">
                  <span className="error-icon" aria-hidden="true">!</span>
                  <div className="grow">{props.rErr}</div>
                </div>
              )}
            </form>
          </td>
        </tr>
      )}
    </>
  );
}
