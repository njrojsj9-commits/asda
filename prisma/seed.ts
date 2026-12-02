import { PrismaClient, AdminLevel, PermissionKey } from "@prisma/client";

const prisma = new PrismaClient();

async function main() {
  // Seed only an explicitly configured initial owner Discord role mapping.
  // Never guess role IDs or seed mock users/records.
  const bootstrapId = process.env.INITIAL_OWNER_DISCORD_ID;
  if (!bootstrapId) {
    console.log("INITIAL_OWNER_DISCORD_ID غير محدد؛ لا توجد بيانات تأسيسية لإضافتها.");
    return;
  }
  console.log("تم التحقق من متغير المؤسس الأولي. أضف Discord Role IDs الفعلية من لوحة المؤسسين لاحقاً.");
}

main().finally(async () => prisma.$disconnect());
