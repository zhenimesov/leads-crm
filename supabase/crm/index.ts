// Edge Function "crm": shared lead storage for the Telegram mini app.
// Access check: Telegram initData signature (Ed25519, Telegram public key) — no bot token needed here.
// Only users in ALLOWED can read/write. Table public.leads has RLS on and no policies: only this function (service role) touches it.
import { createClient } from "npm:@supabase/supabase-js@2";

const BOT_ID = "9124931267";
const ALLOWED = new Set(["665964983", "8945483184", "967513181"]); // owner, Madina, Diana
const TG_PUBKEY = "e7bf03a2fa4602af4580703d88dda5bb59f32ed8b02a56c187fe7d34caed242d"; // Telegram production key
const MAX_AGE = 7 * 24 * 3600;

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { ...cors, "content-type": "application/json" } });

const hex = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const b64url = (s: string) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
let keyP: Promise<CryptoKey> | null = null;

async function verify(initData: string): Promise<string | null> {
  const p = new URLSearchParams(initData);
  const sig = p.get("signature");
  if (!sig) return null;
  const pairs: string[] = [];
  p.forEach((v, k) => { if (k !== "hash" && k !== "signature") pairs.push(k + "=" + v); });
  pairs.sort();
  const msg = new TextEncoder().encode(BOT_ID + ":WebAppData\n" + pairs.join("\n"));
  keyP ??= crypto.subtle.importKey("raw", hex(TG_PUBKEY), { name: "Ed25519" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("Ed25519", await keyP, b64url(sig), msg);
  if (!ok) return null;
  if (Date.now() / 1000 - Number(p.get("auth_date") || 0) > MAX_AGE) return null;
  try { return String(JSON.parse(p.get("user") || "{}").id || "") || null; } catch { return null; }
}

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  let body: any;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  const uid = await verify(String(body.initData || "")).catch(() => null);
  if (!uid || !ALLOWED.has(uid)) return json({ error: "forbidden" }, 403);

  const op = body.op;
  if (op === "list") {
    const { data, error } = await db.from("leads").select("id,data,updated_at,updated_by");
    return error ? json({ error: error.message }, 500) : json({ leads: data, me: uid });
  }
  if (op === "put" || op === "bulk") {
    const items = (op === "put" ? [body.lead] : body.leads || []).filter((l: any) => l && typeof l.id === "string" && l.id.length < 100);
    if (!items.length) return json({ ok: true, n: 0 });
    const rows = items.map((l: any) => ({ id: l.id, data: l.data, updated_at: new Date().toISOString(), updated_by: uid }));
    const { error } = await db.from("leads").upsert(rows);
    return error ? json({ error: error.message }, 500) : json({ ok: true, n: rows.length });
  }
  if (op === "del") {
    const { error } = await db.from("leads").delete().eq("id", String(body.id));
    return error ? json({ error: error.message }, 500) : json({ ok: true });
  }
  if (op === "dm") {
    // Send a text to the caller's own Telegram DM (e.g. the WhatsApp script). Bot token lives in the TG_TOKEN secret.
    const tok = Deno.env.get("TG_TOKEN");
    if (!tok) return json({ error: "no TG_TOKEN secret" }, 501);
    const text = String(body.text || "").slice(0, 4000);
    if (!text) return json({ error: "empty" }, 400);
    const r = await fetch(`https://api.telegram.org/bot${tok}/sendMessage`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chat_id: uid, text }) });
    return r.ok ? json({ ok: true }) : json({ error: "telegram " + r.status }, 502);
  }
  return json({ error: "unknown op" }, 400);
});
