// Read-only: logs in as the owner, loads the subscribers table like a normal visit, sends usage numbers to the API.
import { chromium } from "playwright";
const { PANEL_USER, PANEL_PASS, API_URL, INGEST_KEY } = process.env;
if (!PANEL_USER || !PANEL_PASS || !API_URL || !INGEST_KEY) throw new Error("missing env");
const BASE = "https://smart-radius.com";
const num = (s) => { const m = String(s || "").match(/([\d.,]+)\s*GB/i); return m ? parseFloat(m[1].replace(/,/g, "")) : 0; };
const browser = await chromium.launch();
const page = await (await browser.newContext({ locale: "ar-EG" })).newPage();
await page.goto(BASE + "/login", { waitUntil: "domcontentloaded" });
await page.locator('input[type="text"]').first().fill(PANEL_USER);
await page.locator('input[type="password"]').first().fill(PANEL_PASS);
await Promise.all([page.waitForURL(/smart_a/, { timeout: 30000 }), page.getByRole("button", { name: "دخول" }).click()]);
await page.goto(BASE + "/smart_a/users?filter_status=filterWithALL", { waitUntil: "networkidle" });
await page.waitForSelector("table tbody tr", { timeout: 30000 });
const rows = await page.$$eval("table", (tables) => {
  const t = tables.find((x) => x.querySelector("thead") && /اسم المستخدم/.test(x.innerText));
  if (!t) return [];
  const heads = [...t.querySelectorAll("thead th")].map((h) => h.innerText.trim());
  const ix = (n) => heads.findIndex((h) => h.includes(n));
  const I = { name: ix("اسم المشترك"), user: ix("اسم المستخدم"), exp: ix("تاريخ الانتهاء"), use: ix("الاستهلاك"), last: ix("آخر اتصال"), plan: ix("اسم العرض") };
  return [...t.querySelectorAll("tbody tr")].map((tr) => {
    const c = [...tr.children];
    const g = (i) => (i >= 0 && c[i] ? c[i].innerText.replace(/\s+/g, " ").trim() : "");
    const gbs = c[I.use] ? [...c[I.use].querySelectorAll("div")].filter((d) => !d.querySelector("div")).map((d) => d.innerText).filter((x) => /GB/i.test(x)) : [];
    return { name: g(I.name), username: g(I.user), expiry: g(I.exp), usedTxt: gbs[0] || "", quotaTxt: gbs[1] || "", online: g(I.last), plan: g(I.plan) };
  });
});
await browser.close();
const subs = rows.filter((r) => r.username && r.quotaTxt).map((r) => ({ username: r.username, name: r.name, plan: r.plan, used: num(r.usedTxt), quota: num(r.quotaTxt), expiry: /^\d{4}-\d{2}-\d{2}/.test(r.expiry) ? r.expiry.slice(0, 10) : "", online: r.online }));
console.log("rows read:", subs.length);
if (subs.length < 1) throw new Error("no rows parsed, not sending");
const r = await fetch(API_URL.replace(/\/$/, "") + "/ingest", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + INGEST_KEY }, body: JSON.stringify({ subs }) });
console.log("ingest:", r.status, await r.text());
if (!r.ok) process.exit(1);
