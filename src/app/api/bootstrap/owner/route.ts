import { NextResponse } from "next/server";
import { env } from "@/lib/env";
import { getCurrentUser } from "@/lib/session";

export const runtime = "nodejs";

export async function POST() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "يجب تسجيل الدخول أولاً." }, { status: 401 });
  if (!env.INITIAL_OWNER_DISCORD_ID || user.discordId !== env.INITIAL_OWNER_DISCORD_ID) {
    return NextResponse.json({ error: "هذا الحساب غير مخول بالتهيئة الأولية." }, { status: 403 });
  }
  return NextResponse.json({
    success: true,
    message: "تم التحقق من هوية المؤسس الأولي. انتقل إلى إعداد Role IDs في المرحلة التالية."
  });
}
