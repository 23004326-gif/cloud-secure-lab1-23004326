export const CALLBACK_URL = "https://cloud-secure-lab1-23004326.pages.dev/api/callback";
export const SESSION_COOKIE = "cf_lab_session";
export const STATE_COOKIE = "__Host-lab_oauth_state";
export const VERIFIER_COOKIE = "__Host-lab_oauth_verifier";
export const SESSION_TTL = 3600;
export const OAUTH_TTL = 600;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const sessionIssuer = new URL(CALLBACK_URL).origin;
const base64urlPattern = /^[a-zA-Z0-9_-]+$/;
const encodedHeader = encodeJson({ alg: "HS256", typ: "JWT" });

function bytesToBase64Url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function base64UrlToBytes(value) {
  if (!base64urlPattern.test(value)) throw new Error("Invalid encoding");
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "="));
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytesToBase64Url(bytes) !== value) throw new Error("Invalid encoding");
  return bytes;
}

function encodeJson(value) {
  return bytesToBase64Url(encoder.encode(JSON.stringify(value)));
}

export function randomValue() {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

export async function pkceChallenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(verifier));
  return bytesToBase64Url(new Uint8Array(digest));
}

export function validGitHubLogin(username) {
  return typeof username === "string" && /^[a-zA-Z0-9-]{1,39}$/.test(username);
}

export function readCookie(request, name) {
  const entries = (request.headers.get("Cookie") ?? "").split(";");
  const matches = entries.map((entry) => entry.trim())
    .filter((entry) => entry.startsWith(name + "="));
  return matches.length === 1 ? matches[0].slice(name.length + 1) : "";
}

export function cookie(name, value, maxAge) {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

export function redirect(location, cookies = [], status = 302) {
  const headers = new Headers({
    Location: location,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
  });
  for (const value of cookies) headers.append("Set-Cookie", value);
  return new Response(null, { status, headers });
}

async function sessionKey(secret, usage) {
  const bytes = encoder.encode(typeof secret === "string" ? secret : "");
  if (bytes.length < 32) throw new Error("Session key is missing or too short");
  return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

export async function signSession(username, secret) {
  if (!validGitHubLogin(username)) throw new Error("Invalid GitHub login");
  const iat = Math.floor(Date.now() / 1000);
  const payload = encodeJson({ username, provider: "github", iss: sessionIssuer, iat, exp: iat + SESSION_TTL });
  const input = `${encodedHeader}.${payload}`;
  const signature = await crypto.subtle.sign("HMAC", await sessionKey(secret, "sign"), encoder.encode(input));
  return `${input}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

export async function verifySession(token, secret) {
  if (token.length > 2048) return null;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== encodedHeader) return null;
  const [header, payload, signature] = parts;
  try {
    const signed = encoder.encode(`${header}.${payload}`);
    const valid = await crypto.subtle.verify("HMAC", await sessionKey(secret, "verify"), base64UrlToBytes(signature), signed);
    if (!valid) return null;
    const claims = JSON.parse(decoder.decode(base64UrlToBytes(payload)));
    const now = Math.floor(Date.now() / 1000);
    if (
      !validGitHubLogin(claims.username) ||
      claims.provider !== "github" ||
      claims.iss !== sessionIssuer ||
      !Number.isSafeInteger(claims.iat) ||
      !Number.isSafeInteger(claims.exp) ||
      claims.iat > now ||
      claims.exp <= now ||
      claims.exp <= claims.iat ||
      claims.exp - claims.iat > SESSION_TTL
    ) return null;
    return claims;
  } catch {
    return null;
  }
}
