import { NextResponse } from "next/server";
import { buildDiscordAuthorizeUrl } from "@/lib/discord";
import { randomToken, stateSignature } from "@/lib/security";

export const runtime = "nodejs";

export async function GET() {
  const state = randomToken(32);
  const response = NextResponse.redirect(buildDiscordAuthorizeUrl(state));
  response.cookies.set("rm_oauth_state", stateSignature(state), {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/api/auth/discord/callback",
    maxAge: 600
  });
  return response;
}
