import { z } from "zod";

const envSchema = z.object({
  DATABASE_URL: z.string().min(1),
  DISCORD_CLIENT_ID: z.string().min(1),
  DISCORD_CLIENT_SECRET: z.string().min(1),
  DISCORD_BOT_TOKEN: z.string().min(1),
  DISCORD_REDIRECT_URI: z.string().url(),
  DISCORD_GUILD_ID: z.string().regex(/^\d{17,20}$/),
  SESSION_SECRET: z.string().min(32),
  INITIAL_OWNER_DISCORD_ID: z.string().regex(/^\d{17,20}$/).optional().or(z.literal("")),
  APP_URL: z.string().url().default("http://localhost:3000"),
  SESSION_TTL_DAYS: z.coerce.number().int().min(1).max(30).default(7)
});

const parsed = envSchema.safeParse(process.env);
if (!parsed.success) {
  console.error("خطأ في إعدادات البيئة:", parsed.error.flatten().fieldErrors);
  throw new Error("إعدادات الخادم غير مكتملة أو غير صحيحة. راجع ملف .env.");
}

export const env = parsed.data;
