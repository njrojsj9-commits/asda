import "server-only";
import { cookies, headers } from "next/headers";
import { prisma } from "@/lib/prisma";
import { env } from "@/lib/env";
import { randomToken, sha256 } from "@/lib/security";
import { writeAudit } from "@/lib/audit";
import { AuditAction, SessionStatus } from "@prisma/client";

export const SESSION_COOKIE = "rm_session";

export type AuthenticatedUser = {
  id: string;
  discordId: string;
  username: string;
  globalName: string | null;
  avatar: string | null;
  isActive: boolean;
  roleIds: string[];
  adminLevel: "FOUNDER" | "HIGH" | "MID" | "LOW" | "NONE";
  permissions: string[];
};

export async function createSession(userId: string, actor: {
  discordId: string; username: string;
}): Promise<string> {
  const rawToken = randomToken(48);
  const expiresAt = new Date(Date.now() + env.SESSION_TTL_DAYS * 86400_000);
  const headerStore = await headers();

  await prisma.session.create({
    data: {
      tokenHash: sha256(rawToken),
      userId,
      expiresAt,
      ipAddress: headerStore.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null,
      userAgent: headerStore.get("user-agent")?.slice(0, 500) ?? null
    }
  });

  await prisma.user.update({
    where: { id: userId },
    data: { isActive: true, lastLoginAt: new Date(), lastSeenAt: new Date() }
  });

  await writeAudit({
    actorId: userId, actorDiscordId: actor.discordId, actorName: actor.username,
    action: AuditAction.LOGIN, entityType: "Session", afterData: { expiresAt: expiresAt.toISOString() }
  });

  return rawToken;
}

export async function getCurrentUser(): Promise<AuthenticatedUser | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE)?.value;
  if (!token) return null;

  const session = await prisma.session.findUnique({
    where: { tokenHash: sha256(token) },
    include: {
      user: {
        include: {
          roleAssignments: {
            include: { role: true }
          }
        }
      }
    }
  });

  if (!session || session.status !== SessionStatus.ACTIVE || session.expiresAt <= new Date()) {
    return null;
  }

  const roles = session.user.roleAssignments
    .filter((assignment) => assignment.role.isEnabled)
    .map((assignment) => assignment.role);

  const levels = roles.map((role) => role.adminLevel);
  const order = ["FOUNDER", "HIGH", "MID", "LOW", "NONE"] as const;
  const adminLevel = order.find((level) => levels.includes(level)) ?? "NONE";
  const permissions = [...new Set(roles.flatMap((role) => role.permissions))];

  // The bootstrap owner is only a fallback during first-time provisioning.
  const isBootstrapOwner =
    !!env.INITIAL_OWNER_DISCORD_ID &&
    session.user.discordId === env.INITIAL_OWNER_DISCORD_ID;

  return {
    id: session.user.id,
    discordId: session.user.discordId,
    username: session.user.username,
    globalName: session.user.globalName,
    avatar: session.user.avatar,
    isActive: session.user.isActive,
    roleIds: roles.map((role) => role.id),
    adminLevel: isBootstrapOwner ? "FOUNDER" : adminLevel,
    permissions: isBootstrapOwner
      ? [...new Set([...permissions, "ROLE_MANAGEMENT", "USER_MANAGEMENT", "SYSTEM_SETTINGS", "AUDIT_READ"])]
      : permissions
  };
}

export async function revokeCurrentSession(): Promise<void> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE)?.value;
  if (!token) return;

  const session = await prisma.session.findUnique({
    where: { tokenHash: sha256(token) },
    include: { user: true }
  });
  if (!session || session.status !== SessionStatus.ACTIVE) return;

  await prisma.session.update({
    where: { id: session.id },
    data: { status: SessionStatus.REVOKED, revokedAt: new Date() }
  });

  const otherActive = await prisma.session.count({
    where: {
      userId: session.userId,
      status: SessionStatus.ACTIVE,
      expiresAt: { gt: new Date() },
      id: { not: session.id }
    }
  });

  if (otherActive === 0) {
    await prisma.user.update({
      where: { id: session.userId },
      data: { isActive: false, lastSeenAt: new Date() }
    });
  }

  await writeAudit({
    actorId: session.userId,
    actorDiscordId: session.user.discordId,
    actorName: session.user.username,
    action: AuditAction.LOGOUT,
    entityType: "Session",
    entityId: session.id
  });
}
