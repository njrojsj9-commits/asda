import { NextRequest, NextResponse } from "next/server";

// Middleware is intentionally only a coarse navigation guard.
// Authorization MUST also be enforced in every Route Handler via requireApiAccess.
export function middleware(request: NextRequest) {
  const protectedPath = request.nextUrl.pathname.startsWith("/dashboard");
  const hasSessionCookie = Boolean(request.cookies.get("rm_session")?.value);
  if (protectedPath && !hasSessionCookie) {
    return NextResponse.redirect(new URL("/login", request.url));
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/dashboard/:path*"]
};
