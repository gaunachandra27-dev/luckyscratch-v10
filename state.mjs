import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";

const DEFAULT_SETTINGS = {
  title: "LuckyScratch",
  heroTitle: "Gosok Voucher & Dapatkan Kode Undian!",
  heroDesc: "Masukkan data pembeli, lakukan pembayaran QRIS, lalu gosok voucher 1x pakai untuk membuka kode voucher random Anda.",
  price: 10000,
  qrisName: "LuckyScratch Store",
  qrisId: "ID1234567890",
  qrisImage: "https://api.qrserver.com/v1/create-qr-code/?size=250x250&data=QRIS-LUCKYSCRATCH",
  adminWa: "6281234567890",
  adminPin: "admin123"
};

function jsonResponse(status, data) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function getSecret() {
  return process.env.ADMIN_SESSION_SECRET || "luckyscratch-default-secret-change-in-env";
}

function signToken(pinHash) {
  const exp = Date.now() + 1000 * 60 * 60 * 24; // 24 jam
  const payload = Buffer.from(JSON.stringify({ exp, h: pinHash })).toString("base64url");
  const sig = crypto.createHmac("sha256", getSecret()).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token, currentPin) {
  if (!token || !token.includes(".")) return false;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return false;
  const expectedSig = crypto.createHmac("sha256", getSecret()).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || Date.now() > data.exp) return false;
    const pinHash = crypto.createHash("sha256").update(String(currentPin)).digest("hex");
    return data.h === pinHash;
  } catch {
    return false;
  }
}

function generateRandomCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const pick = (len) => Array.from({ length: len }, () => chars[crypto.randomInt(0, chars.length)]).join("");
  return `LS-${pick(4)}-${pick(4)}`;
}

async function listAllOrders(store) {
  const listed = await store.list({ prefix: "order_" });
  const blobs = listed?.blobs || [];
  const items = await Promise.all(
    blobs.map(b => store.get(b.key, { type: "json" }).catch(() => null))
  );
  return items
    .filter(Boolean)
    .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
}

export default async (request) => {
  const store = getStore({ name: "luckyscratch-prod-v10", consistency: "strong" });
  const settings = (await store.get("settings", { type: "json" })) || DEFAULT_SETTINGS;

  const url = new URL(request.url);
  const orderIdParam = url.searchParams.get("orderId");
  const authHeader = request.headers.get("authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const isAdmin = verifyToken(token, settings.adminPin);

  if (request.method === "GET") {
    const publicSettings = { ...settings };
    delete publicSettings.adminPin;

    if (orderIdParam) {
      const cleanId = orderIdParam.trim().toUpperCase();
      const order = await store.get(`order_${cleanId}`, { type: "json" });
      if (!order) return jsonResponse(404, { ok: false, error: "Pesanan tidak ditemukan" });
      // Sembunyikan kode voucher sebelum approved/scratched
      const safeOrder = order.status === "pending" ? { ...order, voucherCode: "" } : order;
      return jsonResponse(200, { ok: true, settings: publicSettings, order: safeOrder });
    }

    if (isAdmin) {
      const orders = await listAllOrders(store);
      return jsonResponse(200, { ok: true, settings: publicSettings, orders, isAdmin: true });
    }

    return jsonResponse(200, { ok: true, settings: publicSettings, isAdmin: false });
  }

  if (request.method === "POST") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse(400, { ok: false, error: "Format JSON tidak valid" });
    }

    const action = body?.action;

    if (action === "admin_login") {
      const pin = String(body.pin || "").trim();
      if (pin !== String(settings.adminPin)) {
        return jsonResponse(401, { ok: false, error: "PIN admin salah" });
      }
      const pinHash = crypto.createHash("sha256").update(pin).digest("hex");
      const newToken = signToken(pinHash);
      const orders = await listAllOrders(store);
      const publicSettings = { ...settings };
      delete publicSettings.adminPin;
      return jsonResponse(200, { ok: true, token: newToken, settings: publicSettings, orders });
    }

    if (action === "create_order") {
      const name = String(body.name || "").trim().slice(0, 80);
      const phone = String(body.phone || "").trim().slice(0, 25);
      if (!name || !phone) return jsonResponse(400, { ok: false, error: "Nama & No HP wajib diisi" });

      const orderId = "LS-" + crypto.randomInt(100000, 999999);
      const newOrder = {
        id: orderId,
        name,
        phone,
        amount: Number(settings.price || 10000),
        status: "pending",
        voucherCode: "",
        createdAt: new Date().toISOString(),
        scratchedAt: null
      };
      await store.setJSON(`order_${orderId}`, newOrder);
      const publicSettings = { ...settings };
      delete publicSettings.adminPin;
      return jsonResponse(200, { ok: true, order: newOrder, settings: publicSettings });
    }

    if (action === "mark_scratched") {
      const orderId = String(body.orderId || "").trim().toUpperCase();
      const order = await store.get(`order_${orderId}`, { type: "json" });
      if (!order) return jsonResponse(404, { ok: false, error: "Pesanan tidak ditemukan" });
      if (order.status === "pending") {
        return jsonResponse(403, { ok: false, error: "Pembayaran belum dikonfirmasi admin" });
      }
      if (order.status !== "scratched") {
        order.status = "scratched";
        order.scratchedAt = new Date().toISOString();
        await store.setJSON(`order_${orderId}`, order);
      }
      return jsonResponse(200, { ok: true, order });
    }

    // Aksi admin wajib pakai token valid
    if (!isAdmin) {
      return jsonResponse(401, { ok: false, error: "Akses admin ditolak. Silakan login ulang." });
    }

    if (action === "approve_order") {
      const orderId = String(body.orderId || "").trim().toUpperCase();
      const order = await store.get(`order_${orderId}`, { type: "json" });
      if (!order) return jsonResponse(404, { ok: false, error: "Pesanan tidak ditemukan" });
      if (order.status === "pending") {
        order.status = "approved";
        order.voucherCode = generateRandomCode();
        await store.setJSON(`order_${orderId}`, order);
      }
      return jsonResponse(200, { ok: true, order });
    }

    if (action === "save_settings") {
      const s = body.settings || {};
      const nextSettings = {
        ...DEFAULT_SETTINGS,
        ...settings,
        title: String(s.title || DEFAULT_SETTINGS.title).trim().slice(0, 60),
        heroTitle: String(s.heroTitle || DEFAULT_SETTINGS.heroTitle).trim().slice(0, 120),
        heroDesc: String(s.heroDesc || DEFAULT_SETTINGS.heroDesc).trim().slice(0, 260),
        price: Math.max(0, Number(s.price || DEFAULT_SETTINGS.price)),
        qrisName: String(s.qrisName || DEFAULT_SETTINGS.qrisName).trim().slice(0, 80),
        qrisId: String(s.qrisId || DEFAULT_SETTINGS.qrisId).trim().slice(0, 60),
        qrisImage: String(s.qrisImage || DEFAULT_SETTINGS.qrisImage),
        adminWa: String(s.adminWa || DEFAULT_SETTINGS.adminWa).trim().slice(0, 25),
        adminPin: String(s.adminPin || settings.adminPin || DEFAULT_SETTINGS.adminPin).trim().slice(0, 40)
      };
      await store.setJSON("settings", nextSettings);
      const publicSettings = { ...nextSettings };
      delete publicSettings.adminPin;
      return jsonResponse(200, { ok: true, settings: publicSettings });
    }

    return jsonResponse(400, { ok: false, error: "Aksi tidak dikenal" });
  }

  return jsonResponse(405, { ok: false, error: "Method not allowed" });
};
