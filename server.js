const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.disable("x-powered-by");

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

const ROUTE_MAP = {
  BETVIP_TX: process.env.BETVIP_TX_URL,
  BETVIP_MD5: process.env.BETVIP_MD5_URL,
  LC79_TX: process.env.LC79_TX_URL,
  LC79_MD5: process.env.LC79_MD5_URL,
};

function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input)).digest("hex");
}

function xorToBase64(text, key) {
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

    const upstreamUrl = ROUTE_MAP[`${g}_${t}`];
    if (!upstreamUrl) {
      return res.status(400).json({ ok: false, error: "Invalid target" });
    }

    if (!nonce || !devId || !Number.isFinite(ts)) {
      return res.status(403).json({ ok: false, error: "Forbidden" });
    }

    if (Math.abs(Date.now() - ts) > 30000) {
      return res.status(403).json({ ok: false, error: "Expired" });
    }

    const expectedProof = sha256Hex(`${g}:${t}:${ts}:${nonce}:${devId}`);
    if (!proof || proof !== expectedProof) {
      return res.status(403).json({ ok: false, error: "Unauthorized" });
    }

    const upstreamRes = await fetch(upstreamUrl, {
      method: "GET",
      headers: { Accept: "application/json, text/plain, */*" },
    });

    const rawText = await upstreamRes.text();
    const xorKey = sha256Hex(`${nonce}:${devId}:${ts}`).slice(0, 32);
    const payload = xorToBase64(rawText, xorKey);

    return res.json({
      ok: upstreamRes.ok,
      payload,
    });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      error: "Upstream error",
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on ${PORT}`);
});
