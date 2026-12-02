import { redirect } from "next/navigation";
import { getCurrentUser } from "@/lib/session";

const levelNames: Record<string, string> = {
  FOUNDER: "المؤسسون",
  HIGH: "الإدارة العليا",
  MID: "الإدارة الوسطى",
  LOW: "الإدارة الصغرى",
  NONE: "عضو"
};

export const dynamic = "force-dynamic";

export default async function DashboardPage() {
  const user = await getCurrentUser();
  if (!user) redirect("/login");

  return (
    <main className="mx-auto min-h-screen max-w-5xl px-5 py-12">
      <div className="rounded-3xl border border-slate-700 bg-slate-900 p-8">
        <p className="text-sm text-cyan-300">RESPECT MASTER</p>
        <h1 className="mt-3 text-3xl font-bold">مرحباً، {user.globalName ?? user.username}</h1>
        <p className="mt-3 text-slate-400">مستوى الوصول: {levelNames[user.adminLevel]}</p>
        <p className="mt-2 text-xs text-slate-500">Discord ID: {user.discordId}</p>
        <div className="mt-7">
          <h2 className="font-semibold">الصلاحيات الفعلية</h2>
          <div className="mt-3 flex flex-wrap gap-2">
            {user.permissions.length
              ? user.permissions.map((permission) => <span key={permission} className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 px-3 py-2 text-sm text-cyan-100">{permission}</span>)
              : <span className="text-sm text-slate-500">لا توجد صلاحيات مستقلة مرتبطة.</span>}
          </div>
        </div>
        <form action="/api/auth/logout" method="post" className="mt-8">
          <button className="rounded-xl border border-slate-600 px-5 py-3 hover:bg-slate-800" type="submit">تسجيل الخروج</button>
        </form>
      </div>
    </main>
  );
}
