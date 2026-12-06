import { Navigate, Route, Routes } from "react-router-dom";
import AppShell from "./components/AppShell";
import { RequireAuth, RequireRole, RoleHome } from "./auth/guards";
import { ADMIN_ROLES, STAFF_ROLES } from "./auth/access";
import LoginPage from "./pages/LoginPage";
import ChatPage from "./pages/ChatPage";
import TeacherPage from "./pages/TeacherPage";
import DashboardPage from "./pages/DashboardPage";
import ResearchPage from "./pages/ResearchPage";
import AboutPage from "./pages/AboutPage";
import AdminUsersPage from "./pages/AdminUsersPage";

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<AppShell />}>
          <Route path="/" element={<RoleHome />} />
          <Route path="/chat" element={<ChatPage />} />
          <Route path="/about" element={<AboutPage />} />
          <Route element={<RequireRole roles={STAFF_ROLES} />}>
            <Route path="/teacher" element={<TeacherPage />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/research" element={<ResearchPage />} />
          </Route>
          <Route element={<RequireRole roles={ADMIN_ROLES} />}>
            <Route path="/admin/users" element={<AdminUsersPage />} />
          </Route>
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
