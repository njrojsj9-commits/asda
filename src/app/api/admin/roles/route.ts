import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { AdminLevel, PermissionKey, AuditAction } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { requireApiAccess } from "@/lib/rbac";
import { writeAudit } from "@/lib/audit";

export const runtime = "nodejs";

const roleSchema = z.object({
  id: z.string().regex(/^\d{17,20}$/, "Discord Role ID غير صحيح."),
  name: z.string().min(1).max(100),
  adminLevel: z.nativeEnum(AdminLevel),
  permissions: z.array(z.nativeEnum(PermissionKey)).default([]),
  description: z.string().max(500).optional()
});

export async function GET() {
  const access = await requireApiAccess({ levels: ["FOUNDER"], permissions: ["ROLE_MANAGEMENT"] });
  if (access.response) return access.response;

  const roles = await prisma.discordRole.findMany({ orderBy: { createdAt: "asc" } });
  return NextResponse.json({ roles });
}

export async function POST(request: NextRequest) {
  const access = await requireApiAccess({ levels: ["FOUNDER"], permissions: ["ROLE_MANAGEMENT"] });
  if (access.response) return access.response;

  const parsed = roleSchema.safeParse(await request.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "بيانات الرتبة غير صحيحة.", details: parsed.error.flatten() }, { status: 400 });
  }

  const role = await prisma.discordRole.upsert({
    where: { id: parsed.data.id },
    create: parsed.data,
    update: {
      name: parsed.data.name,
      adminLevel: parsed.data.adminLevel,
      permissions: parsed.data.permissions,
      description: parsed.data.description
    }
  });

  await writeAudit({
    actorId: access.user!.id,
    actorDiscordId: access.user!.discordId,
    actorName: access.user!.username,
    action: AuditAction.ROLE_UPDATED,
    entityType: "DiscordRole",
    entityId: role.id,
    afterData: {
      name: role.name,
      adminLevel: role.adminLevel,
      permissions: role.permissions
    }
  });

  return NextResponse.json({ role }, { status: 201 });
}
