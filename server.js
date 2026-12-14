require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});
const isProd = process.env.NODE_ENV === "production";
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "100kb" }));
app.use(express.static("public"));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || "dev-only-change-this-secret",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: isProd, sameSite: "lax", maxAge: 1000 * 60 * 60 * 24 * 14 }
}));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const aiLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 15, standardHeaders: true, legacyHeaders: false });

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, display_name TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS finance_items (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL CHECK(kind IN ('income','expense','debt','bill','budget')),
      title TEXT NOT NULL, category TEXT DEFAULT '',
      amount NUMERIC(14,2) NOT NULL DEFAULT 0,
      paid NUMERIC(14,2) NOT NULL DEFAULT 0,
      due_date DATE, item_date DATE DEFAULT CURRENT_DATE,
      note TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS finance_items_user_idx ON finance_items(user_id, item_date DESC);
  `);
}
const requireAuth = (req, res, next) =>
  req.session.userId ? next() : res.status(401).json({ error: "Vui lòng đăng nhập." });

app.get("/api/me", (req, res) => res.json({
  user: req.session.userId ? { id: req.session.userId, name: req.session.name, email: req.session.email } : null
}));

app.post("/api/register", authLimiter, async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name?.trim() || !email?.trim() || !/^.{8,}$/.test(password || "")) {
      return res.status(400).json({ error: "Nhập tên, email và mật khẩu ít nhất 8 ký tự." });
    }
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query(
      "INSERT INTO users(email,password_hash,display_name) VALUES($1,$2,$3) RETURNING id,email,display_name",
      [email.trim().toLowerCase(), hash, name.trim()]
    );
    req.session.userId = r.rows[0].id;
    req.session.name = r.rows[0].display_name;
    req.session.email = r.rows[0].email;
    res.json({ user: { id: r.rows[0].id, name: r.rows[0].display_name, email: r.rows[0].email } });
  } catch (e) {
    res.status(e.code === "23505" ? 409 : 500).json({ error: e.code === "23505" ? "Email này đã được đăng ký." : "Không thể tạo tài khoản." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const r = await pool.query("SELECT * FROM users WHERE email=$1", [(email || "").trim().toLowerCase()]);
    if (!r.rowCount || !(await bcrypt.compare(password || "", r.rows[0].password_hash))) {
      return res.status(401).json({ error: "Email hoặc mật khẩu chưa đúng." });
    }
    req.session.userId = r.rows[0].id;
    req.session.name = r.rows[0].display_name;
    req.session.email = r.rows[0].email;
    res.json({ user: { id: r.rows[0].id, name: r.rows[0].display_name, email: r.rows[0].email } });
  } catch {
    res.status(500).json({ error: "Đăng nhập chưa thành công." });
  }
});


app.post("/api/advice", requireAuth, aiLimiter, async (req, res) => {
  try {
    if (!process.env.GROQ_API_KEY) {
      return res.status(503).json({
        error: "Chủ website chưa cấu hình Groq API Key."
      });
    }

    const question = String(req.body?.question || "").slice(0, 2000);

    const r = await pool.query(
      `SELECT kind,title,category,amount,paid,due_date,item_date,note
       FROM finance_items
       WHERE user_id=$1
       ORDER BY item_date DESC
       LIMIT 500`,
      [req.session.userId]
    );

    const prompt = `Bạn là trợ lý quản lý tài chính cá nhân Việt Nam.
Đơn vị tiền tệ duy nhất là VND.
Chỉ phân tích dữ liệu của tài khoản đang đăng nhập, không bịa số.
Phân tích thu nhập, chi tiêu, ăn uống, nợ và hóa đơn.
Cảnh báo vượt ngân sách và ngày đến hạn thanh toán.
Dự báo dòng tiền 7 ngày và 30 ngày nếu đủ dữ liệu.
Phân biệt khoản đã xác nhận và khoản chỉ là ước tính.
Nêu rõ giả định, nguy cơ thiếu tiền và 3 hành động thiết thực.
Nếu thiếu dữ liệu, hãy nói rõ cần nhập thêm gì.
Trả lời bằng tiếng Việt, dễ hiểu.

DỮ LIỆU TÀI CHÍNH:
${JSON.stringify(r.rows)}

CÂU HỎI:
${question}`;

    const response = await fetch(
      "https://api.groq.com/openai/v1/chat/completions",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${process.env.GROQ_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          model: process.env.GROQ_MODEL || "openai/gpt-oss-120b",
          messages: [
            {
              role: "user",
              content: prompt
            }
          ],
          max_completion_tokens: 3000
        })
      }
    );

    const payload = await response.json();

    if (!response.ok) {
      console.error("Groq API error:", payload);
      return res.status(502).json({
        error: payload?.error?.message || "Groq AI đang gặp lỗi."
      });
    }

    const answer = payload.choices?.[0]?.message?.content;

    res.json({
      answer: answer || "AI chưa trả lời được."
    });

  } catch (e) {
    console.error("Groq error:", e);
    res.status(500).json({
      error: "Không gọi được Groq AI."
    });
  }
});


app.post("/api/advice", requireAuth, aiLimiter, async (req, res) => {
  try {
    if (!process.env.OPENAI_API_KEY) return res.status(503).json({ error: "Chủ website chưa cấu hình AI API." });
    const question = String(req.body?.question || "").slice(0, 2000);
    const r = await pool.query(
      "SELECT kind,title,category,amount,paid,due_date,item_date,note FROM finance_items WHERE user_id=$1 ORDER BY item_date DESC LIMIT 500",
      [req.session.userId]
    );
    const prompt = `Bạn là trợ lý quản lý tài chính cá nhân Việt Nam. Đơn vị tiền tệ duy nhất là VND (đồng Việt Nam). Phân tích đúng dữ liệu của riêng tài khoản đang đăng nhập, không bịa số. Tính thu chi, dòng tiền, ăn uống, nợ, hóa đơn và cảnh báo vượt chi. Hãy dự báo dòng tiền 7 ngày và 30 ngày tới nếu dữ liệu đủ: dùng các khoản thu/chi có ngày trong tương lai làm khoản dự kiến; tham khảo trung bình chi tiêu gần đây nếu dữ liệu lịch sử đủ; nêu rõ giả định, khoản nào đã xác nhận và khoản nào chỉ là ước tính. Ước tính số dư tương lai theo từng mốc, nhắc ngày có nguy cơ thiếu tiền và khoản cần chuẩn bị. Không coi thu nhập chưa chắc chắn là tiền chắc chắn sẽ nhận. Đưa ra 3 hành động thiết thực. Nếu thiếu dữ liệu thì nói rõ dữ liệu cần nhập thêm. Trả lời tiếng Việt, dễ hiểu.\nDỮ LIỆU: ${JSON.stringify(r.rows)}\nCÂU HỎI: ${question}`;
    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { "Authorization": `Bearer ${process.env.OPENAI_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: process.env.OPENAI_MODEL || "gpt-6-luna", input: prompt })
    });
    const payload = await response.json();
    if (!response.ok) return res.status(502).json({ error: payload?.error?.message || "AI đang gặp lỗi." });
    const answer = payload.output_text || (payload.output || []).flatMap(x => x.content || []).map(x => x.text || "").join("\n");
    res.json({ answer: answer || "AI chưa trả lời được." });
  } catch (e) {
    res.status(500).json({ error: "Không gọi được AI: " + e.message });
  }
});

init().then(() => {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`THU HUẾ đang chạy tại http://localhost:${port}`));
}).catch(e => {
  console.error("Không khởi tạo được cơ sở dữ liệu:", e.message);
  process.exit(1);
});
