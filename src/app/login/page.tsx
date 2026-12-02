import Link from "next/link";

const messages: Record<string, string> = {
  "بيانات عودة Discord غير مكتملة.": "بيانات العودة من Discord غير مكتملة.",
  "فشل التحقق الأمني من OAuth state. أعد محاولة تسجيل الدخول.": "فشل التحقق الأمني. أعد محاولة تسجيل الدخول.",
  "هذا الحساب ليس عضواً في سيرفر Discord المحدد.": "هذا الحساب ليس عضواً في سيرفر Discord المحدد.",
  "رفض Discord طلب البوت. تحقق من صلاحيات البوت ووجوده في السيرفر.": "رفض Discord طلب البوت. تحقق من صلاحيات البوت ووجوده في السيرفر.",
  "تم التحقق من Discord، لكن لا توجد رتبة Role ID مفعّلة ومربوطة بصلاحية في المنصة.": "تم التحقق من Discord، لكن لا توجد رتبة Role ID مفعّلة ومربوطة بصلاحية في المنصة."
};

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ error?: string }> }) {
  const { error } = await searchParams;
  return (
    <main className="flex min-h-screen items-center justify-center px-5">
      <section className="w-full max-w-md rounded-3xl border border-slate-700 bg-slate-900 p-8 text-center shadow-2xl">
        <h1 className="text-3xl font-bold">تسجيل الدخول</h1>
        <p className="mt-3 text-slate-400">استخدم حساب Discord المرتبط بسيرفر Respect Master.</p>
        {error && <div role="alert" className="mt-5 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm leading-7 text-red-200">{messages[error] ?? error}</div>}
        <Link href="/api/auth/discord/login" className="mt-7 block rounded-xl bg-indigo-500 px-5 py-3 font-bold hover:bg-indigo-400">
          المتابعة عبر Discord
        </Link>
      </section>
    </main>
  );
}
