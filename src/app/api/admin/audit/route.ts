import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { requireApiAccess } from "@/lib/rbac";

export const runtime = "nodejs";

export async function GET() {
  const access = await requireApiAccess({ levels: ["FOUNDER"], permissions: ["AUDIT_READ"] });
  if (access.response) return access.response;

  const logs = await prisma.auditLog.findMany({
    orderBy: { createdAt: "desc" },
    take: 100
  });
  return NextResponse.json({ logs });
}

// Deliberately no PATCH/PUT/DELETE handlers: audit records are append-only at application level.
