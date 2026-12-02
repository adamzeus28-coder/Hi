const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.disable("x-powered-by");

// Phục vụ trang chính index.html
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

const URL_MAP = {
  BETVIP_TX: process.env.BETVIP_TX_URL,
  BETVIP_MD5: process.env.BETVIP_MD5_URL,
  LC79_TX: process.env.LC79_TX_URL,
  LC79_MD5: process.env.LC79_MD5_URL,
};

function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input)).digest("hex");
}

function xorCipher(text, key) {
  const keyBuf = Buffer.from(String(key), "utf8");
  const dataBuf = Buffer.from(String(text), "utf8");
  const out = Buffer.alloc(dataBuf.length);
  for (let i = 0; i < dataBuf.length; i++) {
    out[i] = dataBuf[i] ^ keyBuf[i % keyBuf.length];
  }
  return out.toString("base64");
}

app.get("/api/stream", async (req, res) => {
  try {
    const g = String(req.query.g || "").trim().toUpperCase();
    const t = String(req.query.t || "").trim().toUpperCase();
    const ts = Number(req.query.ts || 0);
    const nonce = String(req.query.n || "").trim();

    const proof = String(req.header("X-Zeuss-Proof") || "").trim();
    const devId = String(req.header("X-Zeuss-Dev") || "").trim();

    const key = `${g}_${t}`;
    const targetUrl = URL_MAP[key];

    if (!targetUrl) {
      return res.status(400).json({ ok: false, error: "Invalid game/table" });
    }

    if (!nonce || !devId || !Number.isFinite(ts)) {
      return res.status(403).json({ ok: false, error: "Missing auth fields" });
    }

    // Kiểm tra thời gian hợp lệ trong vòng 30 giây
    if (Math.abs(Date.now() - ts) > 30000) {
      return res.status(403).json({ ok: false, error: "Expired signature" });
    }

    // Khớp công thức SHA-256 với client
    const raw = `${g}:${t}:${ts}:${nonce}:${devId}`;
    const expectedProof = sha256Hex(raw);

    if (!proof || proof !== expectedProof) {
      return res.status(403).json({ ok: false, error: "Invalid signature" });
    }

    const upstreamRes = await fetch(targetUrl, {
      method: "GET",
      headers: { Accept: "application/json, text/plain, */*" },
    });

    const rawBody = await upstreamRes.text();
    const xorKey = sha256Hex(`${nonce}:${devId}:${ts}`).slice(0, 32);
    const payload = xorCipher(rawBody, xorKey);

    return res.json({
      ok: upstreamRes.ok,
      status: upstreamRes.status,
      payload,
    });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      error: "Upstream fetch failed",
      detail: err.message,
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
