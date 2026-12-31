import { SESSION_COOKIE, readCookie, redirect, verifySession } from "../_lib/auth.js";

function forbidden(username) {
  // verifySession limits username to GitHub login characters before interpolation.
  return new Response(`<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>403 | Không có quyền truy cập</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="container">
    <h1>403 – Không có quyền truy cập</h1>
    <p>Tài khoản GitHub <strong>${username}</strong> không có quyền vào khu vực nội bộ.</p>
    <a href="/">Về trang chủ</a>
  </main>
  <footer class="container">Nguyễn Hoàng Tuấn – MSSV 23004326</footer>
</body>
</html>`, {
    status: 403,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "private, no-store",
      "Content-Security-Policy": "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
      "Strict-Transport-Security": "max-age=31536000",
    },
  });
}

export async function onRequest({ request, env, next }) {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return redirect("/login.html?reason=unauthenticated");

  const claims = await verifySession(token, env.SESSION_SECRET);
  if (!claims) return redirect("/login.html?reason=invalid_token");

  const users = (env.ALLOWED_USERS ?? "").split(",").map((name) => name.trim().toLowerCase());
  if (!users.includes(claims.username.toLowerCase())) return forbidden(claims.username);

  const upstream = await next();
  const response = new Response(upstream.body, upstream);
  response.headers.set("Cache-Control", "private, no-store");
  response.headers.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  );
  return response;
}
