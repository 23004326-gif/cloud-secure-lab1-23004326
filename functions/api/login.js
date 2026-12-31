import { CALLBACK_URL, OAUTH_TTL, STATE_COOKIE, VERIFIER_COOKIE, cookie, pkceChallenge, randomValue, redirect } from "../_lib/auth.js";

export async function onRequestGet({ env }) {
  if (!env.GITHUB_CLIENT_ID) return new Response("OAuth chưa được cấu hình.", { status: 503 });
  const state = randomValue();
  const verifier = randomValue();
  const authorize = new URL("https://github.com/login/oauth/authorize");
  authorize.search = new URLSearchParams({
    client_id: env.GITHUB_CLIENT_ID,
    redirect_uri: CALLBACK_URL,
    scope: "read:user",
    state,
    code_challenge: await pkceChallenge(verifier),
    code_challenge_method: "S256",
  }).toString();

  return redirect(authorize.toString(), [
    cookie(STATE_COOKIE, state, OAUTH_TTL),
    cookie(VERIFIER_COOKIE, verifier, OAUTH_TTL),
  ]);
}
