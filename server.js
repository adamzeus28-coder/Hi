const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.disable("x-powered-by");
app.use(express.json({ limit: "1mb" }));

const DATA_DIR = process.env.DATA_DIR || __dirname;
const DB_FILE = path.join(DATA_DIR, "zeuss_server_db.json");

const DEFAULT_DB = {
  users: {
    admin1: {
      password: "1",
      phone: "0900000000",
      email: "admin@zeuss.vip",
      balance: 99999999,
      role: "admin",
      locked: false,
      lockReason: "",
      vipPackage: "VIP Vĩnh Viễn (Admin)",
      vipExpiry: Date.now() + 3650 * 24 * 3600 * 1000,
      transactions: [],
      activityLogs: []
    }
  },
  vipKeys: {},
  config: {
    notice: "Chào mừng đến với ZEUSS SHOP!\nMua Key VIP để mở khóa hệ thống dự đoán AI BET VIP & LC79 theo thời gian thực.\nHỗ trợ Telegram: @cskhzeuss9",
    maint_betvip: false,
    maint_lc79: false,
    top_nap: [
      { name: "Hoang Minh", amount: 5000000 },
      { name: "Quoc Bao", amount: 3000000 },
      { name: "Thanh Tung", amount: 1500000 }
    ]
  }
};

function loadDB() {
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && parsed.users) {
        if (!parsed.users.admin1) {
          parsed.users.admin1 = JSON.parse(JSON.stringify(DEFAULT_DB.users.admin1));
        }
        if (!parsed.vipKeys) parsed.vipKeys = {};
        if (!parsed.config) parsed.config = JSON.parse(JSON.stringify(DEFAULT_DB.config));
        return parsed;
      }
    }
  } catch (e) {
    console.error("Load DB error:", e.message);
  }
  const fresh = JSON.parse(JSON.stringify(DEFAULT_DB));
  saveDB(fresh);
  return fresh;
}

let db = loadDB();

function saveDB(target = db) {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(target, null, 2), "utf8");
  } catch (e) {
    console.error("Save DB error:", e.message);
  }
}

function logUserActivity(username, action, detail = "") {
  const u = db.users[username];
  if (!u) return;
  if (!Array.isArray(u.activityLogs)) u.activityLogs = [];
  u.activityLogs.push({
    time: new Date().toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" }),
    action,
    detail
  });
  if (u.activityLogs.length > 300) {
    u.activityLogs = u.activityLogs.slice(-300);
  }
}

function addTransaction(username, tx) {
  const u = db.users[username];
  if (!u) return;
  if (!Array.isArray(u.transactions)) u.transactions = [];
  u.transactions.push({
    id: "GD" + Date.now().toString().slice(-6) + Math.floor(Math.random() * 90 + 10),
    date: new Date().toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" }),
    ...tx
  });
  if (u.transactions.length > 300) {
    u.transactions = u.transactions.slice(-300);
  }
}

function sanitizeUser(username, u) {
  return {
    username,
    phone: u.phone || "",
    email: u.email || "",
    balance: Number(u.balance || 0),
    role: u.role || "user",
    locked: Boolean(u.locked),
    lockReason: u.lockReason || "",
    vipPackage: u.vipPackage || null,
    vipExpiry: Number(u.vipExpiry || 0),
    transactions: Array.isArray(u.transactions) ? u.transactions : [],
    activityLogs: Array.isArray(u.activityLogs) ? u.activityLogs : []
  };
}

function requireAuthUser(req, res) {
  const username = String(req.header("X-Zeuss-User") || req.body?.username || "").trim();
  const token = String(req.header("X-Zeuss-Token") || req.body?.token || "").trim();
  if (!username || !db.users[username]) {
    res.status(401).json({ ok: false, error: "Phiên đăng nhập không hợp lệ!" });
    return null;
  }
  const u = db.users[username];
  const expectedToken = sha256Hex(`${username}:${u.password}:ZEUSS_SESSION`);
  if (!token || token !== expectedToken) {
    res.status(401).json({ ok: false, error: "Phiên đăng nhập đã hết hạn hoặc mật khẩu đã đổi!" });
    return null;
  }
  if (u.locked) {
    res.status(403).json({
      ok: false,
      locked: true,
      error: `Tài khoản của bạn đã bị KHÓA!\nLý do: ${u.lockReason || "Liên hệ Admin @cskhzeuss9"}`
    });
    return null;
  }
  return { username, user: u };
}

function requireAdminUser(req, res) {
  const auth = requireAuthUser(req, res);
  if (!auth) return null;
  if (auth.user.role !== "admin") {
    res.status(403).json({ ok: false, error: "Bạn không có quyền Admin!" });
    return null;
  }
  return auth;
}

// Trang chủ
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// --- API ĐĂNG KÝ / ĐĂNG NHẬP ---
app.post("/api/auth/login", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "").trim();
  const ip = String(req.body?.ip || req.headers["x-forwarded-for"] || req.socket.remoteAddress || "");
  const device = String(req.body?.device || "Trình duyệt Web");
  const deviceId = String(req.body?.deviceId || "");

  if (!username || !password) {
    return res.status(400).json({ ok: false, error: "Vui lòng nhập đầy đủ tài khoản và mật khẩu!" });
  }
  const u = db.users[username];
  if (!u || u.password !== password) {
    return res.status(401).json({ ok: false, error: "Sai tài khoản hoặc mật khẩu!" });
  }
  if (u.locked) {
    return res.status(403).json({
      ok: false,
      error: `Tài khoản của bạn đã bị KHÓA!\nLý do: ${u.lockReason || "Liên hệ Admin @cskhzeuss9"}`
    });
  }

  logUserActivity(username, "Đăng nhập hệ thống", `IP: ${ip} | Thiết bị: ${device} | Mã thiết bị: ${deviceId}`);
  saveDB();

  const token = sha256Hex(`${username}:${u.password}:ZEUSS_SESSION`);
  return res.json({
    ok: true,
    token,
    user: sanitizeUser(username, u),
    config: db.config
  });
});

app.post("/api/auth/register", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "").trim();
  const phone = String(req.body?.phone || "").trim();
  const email = String(req.body?.email || "").trim();
  const ip = String(req.body?.ip || req.headers["x-forwarded-for"] || req.socket.remoteAddress || "");
  const device = String(req.body?.device || "Trình duyệt Web");

  if (!username || !password || !phone || !email) {
    return res.status(400).json({ ok: false, error: "Vui lòng nhập đầy đủ thông tin đăng ký!" });
  }
  if (db.users[username]) {
    return res.status(409).json({ ok: false, error: "Tên tài khoản đã tồn tại!" });
  }

  db.users[username] = {
    password,
    phone,
    email,
    balance: 0,
    role: "user",
    locked: false,
    lockReason: "",
    vipPackage: null,
    vipExpiry: 0,
    transactions: [],
    activityLogs: [
      {
        time: new Date().toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" }),
        action: "Đăng ký tài khoản",
        detail: `Tài khoản: ${username} | SĐT: ${phone} | Email: ${email} | IP: ${ip} | Thiết bị: ${device}`
      }
    ]
  };
  saveDB();
  return res.json({ ok: true });
});

// Đồng bộ trạng thái user & config toàn server
app.get("/api/state", (req, res) => {
  const auth = requireAuthUser(req, res);
  if (!auth) return;
  return res.json({
    ok: true,
    user: sanitizeUser(auth.username, auth.user),
    config: db.config
  });
});

// Đổi mật khẩu
app.post("/api/user/change-password", (req, res) => {
  const auth = requireAuthUser(req, res);
  if (!auth) return;

  const oldPass = String(req.body?.oldPass || "");
  const newPass = String(req.body?.newPass || "");
  const ip = String(req.body?.ip || "");
  const device = String(req.body?.device || "");

  if (!oldPass || !newPass) {
    return res.status(400).json({ ok: false, error: "Vui lòng nhập đầy đủ mật khẩu!" });
  }
  if (auth.user.password !== oldPass) {
    return res.status(400).json({ ok: false, error: "Mật khẩu cũ không đúng!" });
  }
  if (newPass.length < 3) {
    return res.status(400).json({ ok: false, error: "Mật khẩu mới phải từ 3 ký tự trở lên!" });
  }

  auth.user.password = newPass;
  logUserActivity(auth.username, "Đổi mật khẩu tài khoản", `IP: ${ip} | Thiết bị: ${device}`);
  saveDB();

  const newToken = sha256Hex(`${auth.username}:${newPass}:ZEUSS_SESSION`);
  return res.json({ ok: true, token: newToken });
});

// Ghi nhật ký hoạt động
app.post("/api/user/log", (req, res) => {
  const auth = requireAuthUser(req, res);
  if (!auth) return;
  const action = String(req.body?.action || "").trim();
  const detail = String(req.body?.detail || "").trim();
  if (action) {
    logUserActivity(auth.username, action, detail);
    saveDB();
  }
  return res.json({ ok: true });
});

// Mua Key VIP
app.post("/api/vip/buy", (req, res) => {
  const auth = requireAuthUser(req, res);
  if (!auth) return;

  const pkgName = String(req.body?.pkgName || "").trim();
  const price = Number(req.body?.price || 0);
  const hours = Number(req.body?.hours || 0);

  if (!pkgName || price <= 0 || hours <= 0) {
    return res.status(400).json({ ok: false, error: "Gói VIP không hợp lệ!" });
  }
  if (auth.user.balance < price) {
    return res.status(400).json({ ok: false, insufficient: true, error: `Số dư ví không đủ (${price.toLocaleString("vi-VN")}đ)!` });
  }

  auth.user.balance -= price;
  const newKey =
    "ZEUSS-VIP-" +
    crypto.randomBytes(2).toString("hex").toUpperCase() +
    "-" +
    crypto.randomBytes(2).toString("hex").toUpperCase();

  db.vipKeys[newKey] = {
    pkgName,
    hours,
    used: false,
    usedBy: null,
    createdBy: auth.username,
    createdAt: new Date().toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" })
  };

  addTransaction(auth.username, {
    direction: "OUT",
    title: `Mua Key VIP: ${pkgName}`,
    amount: price,
    detail: `Mã Key VIP: ${newKey}\nThời hạn: ${hours} giờ\n(Vào mục "Nhập Key" để kích hoạt)`
  });
  logUserActivity(auth.username, `Mua Key VIP (${pkgName})`, `Giá: ${price.toLocaleString("vi-VN")}đ | Key: ${newKey} | Hạn: ${hours} giờ`);
  saveDB();

  return res.json({
    ok: true,
    key: newKey,
    user: sanitizeUser(auth.username, auth.user)
  });
});

// Kích hoạt Key VIP
app.post("/api/vip/activate", (req, res) => {
  const auth = requireAuthUser(req, res);
  if (!auth) return;

  const keyCode = String(req.body?.keyCode || "").trim().toUpperCase();
  if (!keyCode) {
    return res.status(400).json({ ok: false, error: "Vui lòng nhập mã Key VIP!" });
  }

  const keyObj = db.vipKeys[keyCode];
  if (!keyObj) {
    return res.status(404).json({ ok: false, error: "Mã Key không tồn tại hoặc không hợp lệ!" });
  }
  if (keyObj.used) {
    return res.status(400).json({ ok: false, error: `Mã Key này đã được kích hoạt bởi tài khoản "${keyObj.usedBy}"!` });
  }

  const now = Date.now();
  const baseTime = auth.user.vipExpiry && auth.user.vipExpiry > now ? auth.user.vipExpiry : now;
  auth.user.vipExpiry = baseTime + keyObj.hours * 3600 * 1000;
  auth.user.vipPackage = keyObj.pkgName;

  keyObj.used = true;
  keyObj.usedBy = auth.username;

  addTransaction(auth.username, {
    direction: "IN",
    title: `Kích hoạt Key VIP (${keyObj.pkgName})`,
    amount: 0,
    detail: `Mã Key: ${keyCode}\nHạn dùng mới: ${new Date(auth.user.vipExpiry).toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" })}`
  });
  logUserActivity(
    auth.username,
    "Kích hoạt Key VIP",
    `Key: ${keyCode} | Gói: ${keyObj.pkgName} | HSD: ${new Date(auth.user.vipExpiry).toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" })}`
  );
  saveDB();

  return res.json({
    ok: true,
    pkgName: keyObj.pkgName,
    vipExpiry: auth.user.vipExpiry,
    user: sanitizeUser(auth.username, auth.user)
  });
});

// --- ADMIN API (CÔNG KHAI TOÀN SERVER) ---
app.get("/api/admin/overview", (req, res) => {
  const auth = requireAdminUser(req, res);
  if (!auth) return;

  const usersSummary = {};
  for (const [uname, u] of Object.entries(db.users)) {
    usersSummary[uname] = sanitizeUser(uname, u);
  }
  return res.json({
    ok: true,
    users: usersSummary,
    vipKeys: db.vipKeys,
    config: db.config
  });
});

app.post("/api/admin/config", (req, res) => {
  const auth = requireAdminUser(req, res);
  if (!auth) return;

  db.config.maint_betvip = Boolean(req.body?.maint_betvip);
  db.config.maint_lc79 = Boolean(req.body?.maint_lc79);
  db.config.notice = String(req.body?.notice || "");
  if (Array.isArray(req.body?.top_nap)) {
    db.config.top_nap = req.body.top_nap
      .map((item) => ({
        name: String(item.name || "").trim(),
        amount: Number(item.amount || 0)
      }))
      .filter((item) => item.name)
      .sort((a, b) => b.amount - a.amount);
  }
  saveDB();
  return res.json({ ok: true, config: db.config });
});

app.post("/api/admin/create-key", (req, res) => {
  const auth = requireAdminUser(req, res);
  if (!auth) return;

  let code = String(req.body?.code || "").trim().toUpperCase();
  if (!code) {
    code =
      "ZEUSS-VIP-" +
      crypto.randomBytes(2).toString("hex").toUpperCase() +
      "-" +
      crypto.randomBytes(2).toString("hex").toUpperCase();
  }
  if (db.vipKeys[code]) {
    return res.status(409).json({ ok: false, error: "Mã Key này đã tồn tại!" });
  }

  const pkgName = String(req.body?.pkgName || "Key VIP Tùy Chỉnh").trim();
  const hours = Number(req.body?.hours || 0);
  if (hours <= 0) {
    return res.status(400).json({ ok: false, error: "Thời hạn Key không hợp lệ!" });
  }

  db.vipKeys[code] = {
    pkgName,
    hours,
    used: false,
    usedBy: null,
    createdBy: auth.username,
    createdAt: new Date().toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh" })
  };
  saveDB();
  return res.json({ ok: true, code, vipKeys: db.vipKeys });
});

app.post("/api/admin/balance", (req, res) => {
  const auth = requireAdminUser(req, res);
  if (!auth) return;

  const targetUser = String(req.body?.targetUser || "").trim();
  const mode = String(req.body?.mode || "").trim();
  const amount = Number(req.body?.amount || 0);
  const adminName = String(req.body?.adminName || auth.username).trim();
  const reason = String(req.body?.reason || (mode === "add" ? "Admin cộng tiền" : "Admin trừ tiền")).trim();

  if (!targetUser || !db.users[targetUser]) {
    return res.status(404).json({ ok: false, error: "Không tìm thấy tài khoản người dùng!" });
  }
  if (amount <= 0) {
    return res.status(400).json({ ok: false, error: "Số tiền không hợp lệ!" });
  }

  if (mode === "add") {
    db.users[targetUser].balance += amount;
    addTransaction(targetUser, {
      direction: "IN",
      title: `Admin ${adminName} cộng tiền`,
      amount,
      detail: `Admin thực hiện: ${adminName}\nLý do: ${reason}`
    });
    logUserActivity(targetUser, `Admin ${adminName} cộng tiền`, `+${amount.toLocaleString("vi-VN")}đ | Lý do: ${reason}`);
  } else if (mode === "sub") {
    db.users[targetUser].balance = Math.max(0, db.users[targetUser].balance - amount);
    addTransaction(targetUser, {
      direction: "OUT",
      title: `Admin ${adminName} trừ tiền`,
      amount,
      detail: `Admin thực hiện: ${adminName}\nLý do: ${reason}`
    });
    logUserActivity(targetUser, `Admin ${adminName} trừ tiền`, `-${amount.toLocaleString("vi-VN")}đ | Lý do: ${reason}`);
  } else {
    return res.status(400).json({ ok: false, error: "Thao tác không hợp lệ!" });
  }

  saveDB();
  return res.json({ ok: true, user: sanitizeUser(targetUser, db.users[targetUser]) });
});

app.post("/api/admin/lock", (req, res) => {
  const auth = requireAdminUser(req, res);
  if (!auth) return;

  const targetUser = String(req.body?.targetUser || "").trim();
  const shouldLock = Boolean(req.body?.shouldLock);
  const reason = String(req.body?.reason || "Vi phạm quy định").trim();

  if (!targetUser || !db.users[targetUser]) {
    return res.status(404).json({ ok: false, error: "Không tìm thấy tài khoản!" });
  }
  if (targetUser === auth.username) {
    return res.status(400).json({ ok: false, error: "Không thể tự khóa tài khoản đang đăng nhập!" });
  }

  db.users[targetUser].locked = shouldLock;
  db.users[targetUser].lockReason = shouldLock ? reason : "";
  logUserActivity(targetUser, shouldLock ? "Bị Admin khóa tài khoản" : "Được Admin mở khóa tài khoản", shouldLock ? reason : "");
  saveDB();
  return res.json({ ok: true });
});

// --- API STREAM DỰ ĐOÁN (GIẤU 4 URL TRONG ENV + MÃ HÓA XOR) ---
const ROUTE_MAP = {
  BETVIP_TX: process.env.BETVIP_TX_URL,
  BETVIP_MD5: process.env.BETVIP_MD5_URL,
  LC79_TX: process.env.LC79_TX_URL,
  LC79_MD5: process.env.LC79_MD5_URL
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
      return res.status(400).json({ ok: false, error: "Invalid target or missing env URL" });
    }

    if (!nonce || !devId || !Number.isFinite(ts)) {
      return res.status(403).json({ ok: false, error: "Forbidden" });
    }

    if (Math.abs(Date.now() - ts) > 60000) {
      return res.status(403).json({ ok: false, error: "Expired" });
    }

    const expectedProof = sha256Hex(`${g}:${t}:${ts}:${nonce}:${devId}`);
    if (!proof || proof !== expectedProof) {
      return res.status(403).json({ ok: false, error: "Unauthorized" });
    }

    const sep = upstreamUrl.includes("?") ? "&" : "?";
    const targetWithBust = `${upstreamUrl}${sep}_t=${Date.now()}`;

    const upstreamRes = await fetch(targetWithBust, {
      method: "GET",
      headers: {
        Accept: "application/json, text/plain, */*",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
      }
    });

    const rawText = await upstreamRes.text();
    const xorKey = sha256Hex(`${nonce}:${devId}:${ts}`).slice(0, 32);
    const payload = xorToBase64(rawText, xorKey);

    return res.json({
      ok: upstreamRes.ok,
      payload
    });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      error: "Upstream error"
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on ${PORT}`);
});
