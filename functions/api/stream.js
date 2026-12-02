export async function onRequestGet(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const g = (url.searchParams.get("g") || "").toLowerCase();
  const t = (url.searchParams.get("t") || "tx").toLowerCase();
  const ts = Number(url.searchParams.get("ts") || 0);
  const nonce = url.searchParams.get("n") || "";
  const proof = request.headers.get("X-Zeuss-Proof") || "";
  const devId = request.headers.get("X-Zeuss-Dev") || "";

  // 1. Chặn truy cập trực tiếp từ trình duyệt / tool ngoài (curl, python requests, postman)
  if (!proof || !devId || !nonce || !ts || Math.abs(Date.now() - ts) > 30000) {
    return new Response(JSON.stringify({ err: "Unauthorized" }), {
      status: 403,
      headers: { "Content-Type": "application/json" }
    });
  }

  // 2. Kiểm tra chữ ký SHA-256 khớp với thiết bị & thời gian
  const raw = `${g}:${t}:${ts}:${nonce}:${devId}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
  const expectedProof = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, "0")).join("");
  if (proof !== expectedProof) {
    return new Response(JSON.stringify({ err: "Invalid signature" }), {
      status: 403,
      headers: { "Content-Type": "application/json" }
    });
  }

  // 3. Lấy URL API gốc từ biến môi trường bí mật của Cloudflare (không bao giờ lộ ra frontend)
  const upstreamMap = {
    "bv_tx": env.BETVIP_TX_URL,
    "bv_md5": env.BETVIP_MD5_URL,
    "lc_tx": env.LC79_TX_URL,
    "lc_md5": env.LC79_MD5_URL
  };

  const targetUrl = upstreamMap[`${g}_${t}`];
  if (!targetUrl) {
    return new Response(JSON.stringify({ err: "Service unavailable" }), {
      status: 404,
      headers: { "Content-Type": "application/json" }
    });
  }

  try {
    const upstreamRes = await fetch(`${targetUrl}${targetUrl.includes("?") ? "&" : "?"}_t=${Date.now()}`, {
      headers: { "Accept": "application/json" }
    });
    const rawJson = await upstreamRes.text();

    // 4. Mã hóa động dữ liệu trả về trước khi gửi xuống trình duyệt
    const respTs = Date.now();
    const respNonce = crypto.randomUUID().slice(0, 8);
    const keyStr = `${respTs}.${respNonce}.ZEUSS_SHIELD_2026`;
    const plainBytes = new TextEncoder().encode(rawJson);
    const cipherBytes = new Uint8Array(plainBytes.length);
    for (let i = 0; i < plainBytes.length; i++) {
      cipherBytes[i] = plainBytes[i] ^ keyStr.charCodeAt(i % keyStr.length);
    }

    let bin = "";
    for (let i = 0; i < cipherBytes.length; i++) {
      bin += String.fromCharCode(cipherBytes[i]);
    }
    const encodedPayload = btoa(bin);

    return new Response(JSON.stringify({
      ts: respTs,
      n: respNonce,
      d: encodedPayload
    }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store, no-cache, must-revalidate"
      }
    });
  } catch (err) {
    return new Response(JSON.stringify({ err: "Gateway timeout" }), {
      status: 502,
      headers: { "Content-Type": "application/json" }
    });
  }
}
