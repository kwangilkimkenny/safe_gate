import { Navigate, Outlet, useLocation } from "react-router-dom";
import type { Role } from "../api/types";
import { useI18n } from "../i18n";
import { Spinner } from "../components/ui";
import { useAuth } from "./AuthContext";
import { hasRole } from "./access";

/** Layout guard: anonymous visitors go to /login and come back to the page they asked for. */
export function RequireAuth() {
  const { status } = useAuth();
  const { t } = useI18n();
  const location = useLocation();
  if (status === "loading") {
    return (
      <div className="page">
        <div className="row gap8 muted">
          <Spinner /> {t("auth.checking")}
        </div>
      </div>
    );
  }
  if (status === "anon") {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  return <Outlet />;
}

/** Layout guard: signed-in users outside the allowed roles are sent back to the chat. */
export function RequireRole({ roles }: { roles: Role[] }) {
  const { user } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  if (!hasRole(user.role, roles)) return <Navigate to="/" replace />;
  return <Outlet />;
}

/** Start page by role: teachers open their class statistics, everyone else the student chat. */
export function RoleHome() {
  const { user } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  return <Navigate to={user.role === "teacher" ? "/dashboard" : "/chat"} replace />;
}
