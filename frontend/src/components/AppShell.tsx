import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { api } from "../api/client";
import type { HealthResponse, Role } from "../api/types";
import { useI18n, type I18nKey } from "../i18n";
import { SafeGateMark } from "./ui";
import { useAuth } from "../auth/AuthContext";
import { ADMIN_ROLES, ALL_ROLES, STAFF_ROLES, hasRole } from "../auth/access";

type HealthState = { kind: "checking" } | { kind: "ok"; data: HealthResponse } | { kind: "down" };

function HealthDot() {
  const { t } = useI18n();
  const [h, setH] = useState<HealthState>({ kind: "checking" });
  useEffect(() => {
    let alive = true;
    const check = () =>
      api
        .health()
        .then((data) => alive && setH({ kind: data?.status === "ok" ? "ok" : "down", data } as HealthState))
        .catch(() => alive && setH({ kind: "down" }));
    check();
    const id = setInterval(check, 15000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, []);
  const label =
    h.kind === "checking" ? t("health.checking") : h.kind === "ok" ? t("health.ok") : t("health.down");
  const sub = h.kind === "ok" && !h.data.ollama ? ` · ${t("health.ollama_off")}` : "";
  const title =
    h.kind === "ok"
      ? `v${h.data.version} · ollama=${h.data.ollama} · ml_model_loaded=${h.data.ml_model_loaded}`
      : label;
  return (
    <span className={`health health-${h.kind}${sub ? " health-partial" : ""}`} title={title}>
      <span className="health-dot" aria-hidden="true" />
      <span className="health-label">
        {label}
        {sub}
      </span>
    </span>
  );
}

/** Nav entries and the roles that may see them. Route guards enforce the same matrix. */
const NAV: { to: string; key: I18nKey; roles: Role[]; teacherKey?: I18nKey }[] = [
  { to: "/dashboard", key: "nav.dashboard", roles: ["teacher"], teacherKey: "nav.dashboard_teacher" },
  { to: "/teacher", key: "nav.teacher", roles: STAFF_ROLES },
  { to: "/research", key: "nav.research", roles: STAFF_ROLES },
  { to: "/chat", key: "nav.chat", roles: ["student", "admin"] },
  { to: "/chat", key: "nav.chat", roles: ["teacher"], teacherKey: "nav.chat_trial" },
  { to: "/dashboard", key: "nav.dashboard", roles: ["admin"] },
  { to: "/about", key: "nav.about", roles: ALL_ROLES },
  { to: "/admin/users", key: "nav.admin_users", roles: ADMIN_ROLES },
];

export default function AppShell() {
  const { t, lang, setLang } = useI18n();
  const { user, logout } = useAuth();
  const links = NAV.filter((l) => hasRole(user?.role, l.roles));
  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-inner">
          <NavLink to="/" className="brand" aria-label="SafeGate EDU">
            <SafeGateMark size={30} />
            <span className="brand-name">
              SafeGate <span className="brand-edu">EDU</span>
            </span>
          </NavLink>
          {user?.role === "teacher" && <span className="teacher-mode">{t("shell.teacher_mode")}</span>}
          <nav className="nav" aria-label="main">
            {links.map((l) => (
              <NavLink key={l.to} to={l.to} end={l.to === "/"} className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
                {t(user?.role === "teacher" && l.teacherKey ? l.teacherKey : l.key)}
              </NavLink>
            ))}
          </nav>
          <div className="topbar-right">
            <HealthDot />
            {user && (
              <span className="user-tag" title={user.username}>
                <span className="user-name">{user.username}</span>
                <span className={`role-chip role-${user.role}`}>{t(`role.${user.role}`)}</span>
              </span>
            )}
            <button className="btn btn-ghost btn-sm" onClick={() => void logout()}>
              {t("auth.logout")}
            </button>
            <button
              className="btn btn-ghost btn-sm lang-btn"
              onClick={() => setLang(lang === "ko" ? "en" : "ko")}
              aria-label="Switch language"
            >
              {t("lang.toggle")}
            </button>
          </div>
        </div>
      </header>
      <main className="main">
        <Outlet />
      </main>
      <footer className="footer">SafeGate EDU · Conrad Challenge 2026 · Cyber-Technology &amp; Security</footer>
    </div>
  );
}
