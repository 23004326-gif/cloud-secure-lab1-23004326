import { SESSION_COOKIE, cookie, redirect } from "../_lib/auth.js";

export function onRequestPost() {
  return redirect("/", [cookie(SESSION_COOKIE, "", 0)], 303);
}
