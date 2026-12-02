import Link from "next/link";

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col items-center justify-center px-6 text-center">
      <div className="mb-5 rounded-2xl border border-cyan-400/20 bg-cyan-400/10 px-4 py-2 text-sm text-cyan-200">
        RESPECT MASTER · ADMINISTRATION
      </div>
      <h1 className="text-5xl font-bold tracking-tight">Respect Master</h1>
      <p className="mt-5 max-w-xl leading-8 text-slate-400">
        منصة إدارية موحدة وآمنة لإدارة طاقم سيرفر FiveM وربط الصلاحيات بحساب Discord.
      </p>
      <Link className="mt-8 rounded-xl bg-cyan-400 px-7 py-3 font-bold text-slate-950 hover:bg-cyan-300" href="/api/auth/discord/login">
        تسجيل الدخول عبر Discord
      </Link>
      <p className="mt-5 text-xs text-slate-500">يتم التحقق من العضوية والرتب من جهة الخادم.</p>
    </main>
  );
}
