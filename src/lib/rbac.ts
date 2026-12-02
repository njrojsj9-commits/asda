import "server-only";
import { NextResponse } from "next/server";
import { getCurrentUser, type AuthenticatedUser } from "@/lib/session";

export type AccessRule = {
  levels?: Array<"FOUNDER" | "HIGH" | "MID" | "LOW">;
  permissions?: string[];
  requireAllPermissions?: boolean;
};

export function hasAccess(user: AuthenticatedUser, rule: AccessRule): boolean {
  const levelAllowed = rule.levels
    ? rule.levels.includes(user.adminLevel as Exclude<AuthenticatedUser["adminLevel"], "NONE">)
    : true;

  const permissionAllowed = rule.permissions
    ? (rule.requireAllPermissions
        ? rule.permissions.every((permission) => user.permissions.includes(permission))
        : rule.permissions.some((permission) => user.permissions.includes(permission)))
    : true;

  return levelAllowed && permissionAllowed && (Boolean(rule.levels?.length) || Boolean(rule.permissions?.length));
}

export async function requireApiAccess(rule: AccessRule) {
  const user = await getCurrentUser();
  if (!user) {
    return { user: null, response: NextResponse.json({ error: "يجب تسجيل الدخول أولاً." }, { status: 401 }) };
  }
  if (!hasAccess(user, rule)) {
    return { user: null, response: NextResponse.json({ error: "ليس لديك صلاحية للوصول إلى هذا المورد." }, { status: 403 }) };
  }
  return { user, response: null };
}

export async function requirePageAccess(rule: AccessRule) {
  const user = await getCurrentUser();
  if (!user) return { user: null, reason: "UNAUTHENTICATED" as const };
  if (!hasAccess(user, rule)) return { user: null, reason: "FORBIDDEN" as const };
  return { user, reason: null };
}
