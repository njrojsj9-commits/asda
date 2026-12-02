import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { exchangeCode, getDiscordUser, getGuildMemberRoles, DiscordApiError } from "@/lib/discord";
import { env } from "@/lib/env";
import { prisma } from "@/lib/prisma";
import { createSession, SESSION_COOKIE } from "@/lib/session";
import { safeEqual, stateSignature } from "@/lib/security";
import { writeAudit } from "@/lib/audit";
import { AuditAction } from "@prisma/client";

export const runtime = "nodejs";

const querySchema = z.object({
  code: z.string().min(1),
  state: z.string().min(20)
});

function fail(message: string, status = 400) {
  const url = new URL("/login", env.APP_URL);
  url.searchParams.set("error", message);
  return NextResponse.redirect(url, status);
}

export async function GET(request: NextRequest) {
  const parsed = querySchema.safeParse({
    code: request.nextUrl.searchParams.get("code"),
    state: request.nextUrl.searchParams.get("state")
  });
  if (!parsed.success) return fail("بيانات عودة Discord غير مكتملة.");

  const stateCookie = request.cookies.get("rm_oauth_state")?.value;
  if (!stateCookie || !safeEqual(stateCookie, stateSignature(parsed.data.state))) {
    return fail("فشل التحقق الأمني من OAuth state. أعد محاولة تسجيل الدخول.");
  }

  try {
    const token = await exchangeCode(parsed.data.code);
    const discordUser = await getDiscordUser(token.access_token);

    let roleIds: string[];
    try {
      roleIds = await getGuildMemberRoles(discordUser.id);
    } catch (error) {
      if (error instanceof DiscordApiError && error.status === 404) {
        return fail("هذا الحساب ليس عضواً في سيرفر Discord المحدد.", 302);
      }
      if (error instanceof DiscordApiError && error.status === 403) {
        return fail("رفض Discord طلب البوت. تحقق من صلاحيات البوت ووجوده في السيرفر.", 302);
      }
      throw error;
    }

    const user = await prisma.user.upsert({
      where: { discordId: discordUser.id },
      create: {
        discordId: discordUser.id,
        username: discordUser.username,
        globalName: discordUser.global_name,
        avatar: discordUser.avatar,
        isGuildMember: true
      },
      update: {
        username: discordUser.username,
        globalName: discordUser.global_name,
        avatar: discordUser.avatar,
        isGuildMember: true
      }
    });

    // Sync only roles configured in the database. Unknown Discord roles grant nothing.
    const configuredRoles = await prisma.discordRole.findMany({
      where: { id: { in: roleIds }, isEnabled: true },
      select: { id: true }
    });
    const allowedIds = configuredRoles.map((role) => role.id);

    await prisma.$transaction([
      prisma.userRole.deleteMany({ where: { userId: user.id } }),
      ...(allowedIds.length
        ? [prisma.userRole.createMany({
            data: allowedIds.map((roleId) => ({ userId: user.id, roleId })),
            skipDuplicates: true
          })]
        : [])
    ]);

    const isBootstrapOwner =
      !!env.INITIAL_OWNER_DISCORD_ID &&
      discordUser.id === env.INITIAL_OWNER_DISCORD_ID;

    const hasConfiguredAccess = allowedIds.length > 0;
    if (!hasConfiguredAccess && !isBootstrapOwner) {
      await writeAudit({
        actorId: user.id, actorDiscordId: user.discordId, actorName: user.username,
        action: AuditAction.OTHER, entityType: "Authentication",
        afterData: { result: "DENIED_NO_CONFIGURED_ROLE", discordRoleIds: roleIds }
      });
      return fail("تم التحقق من Discord، لكن لا توجد رتبة Role ID مفعّلة ومربوطة بصلاحية في المنصة.", 302);
    }

    const rawSession = await createSession(user.id, {
      discordId: user.discordId,
      username: user.username
    });

    const response = NextResponse.redirect(new URL("/dashboard", env.APP_URL));
    response.cookies.set(SESSION_COOKIE, rawSession, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge: env.SESSION_TTL_DAYS * 86400
    });
    response.cookies.set("rm_oauth_state", "", { path: "/api/auth/discord/callback", maxAge: 0 });
    return response;
  } catch (error) {
    console.error("Discord OAuth callback failed:", error);
    const message = error instanceof DiscordApiError
      ? "تعذر إكمال التحقق مع Discord. راجع إعدادات التطبيق والبوت."
      : "حدث خطأ داخلي أثناء تسجيل الدخول. راجع سجلات الخادم.";
    return fail(message, 302);
  }
}
