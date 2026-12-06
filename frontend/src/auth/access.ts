import type { Role } from "../api/types";

/** Roles that may open the teacher and dashboard screens. */
export const STAFF_ROLES: Role[] = ["teacher", "admin"];

/** Only admins see the recent-events table on the dashboard. */
export const EVENTS_ROLES: Role[] = ["admin"];

/** Roles that may open the user management screen. */
export const ADMIN_ROLES: Role[] = ["admin"];

/** Every signed-in role. */
export const ALL_ROLES: Role[] = ["student", "teacher", "admin"];

export function hasRole(role: Role | undefined, allowed: Role[]): boolean {
  return !!role && allowed.includes(role);
}
