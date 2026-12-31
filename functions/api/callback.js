import {
  CALLBACK_URL, SESSION_COOKIE, SESSION_TTL, STATE_COOKIE, VERIFIER_COOKIE,
  cookie, readCookie, redirect, signSession, validGitHubLogin,
} from "../_lib/auth.js";

export async function onRequestGet({ request, env }) {
  const params = new URL(request.url).searchParams;
  const clearFlow = [cookie(STATE_COOKIE, "", 0), cookie(VERIFIER_COOKIE, "", 0)];
  const fail = (reason) => redirect(`/login.html?reason=${reason}`, clearFlow);
  const code = params.get("code");
  if (!code) return fail("oauth_cancelled");

  const state = readCookie(request, STATE_COOKIE);
  const verifier = readCookie(request, VERIFIER_COOKIE);
  if (!state || !verifier || params.get("state") !== state) return fail("invalid_state");
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) return fail("token_failed");

  try {
    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json" },
      body: new URLSearchParams({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: CALLBACK_URL,
        code_verifier: verifier,
      }),
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    if (!tokenResponse.ok) return fail("token_failed");
    const { access_token: accessToken } = await tokenResponse.json();
    if (typeof accessToken !== "string" || !accessToken) return fail("token_failed");

    const userResponse = await fetch("https://api.github.com/user", {
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${accessToken}`,
        "User-Agent": "cloud-secure-lab2-23004326",
      },
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    if (!userResponse.ok) return fail("token_failed");
    const { login } = await userResponse.json();
    if (!validGitHubLogin(login)) return fail("token_failed");

    const session = await signSession(login, env.SESSION_SECRET);
    return redirect("/admin/", [...clearFlow, cookie(SESSION_COOKIE, session, SESSION_TTL)]);
  } catch {
    return fail("token_failed");
  }
}
