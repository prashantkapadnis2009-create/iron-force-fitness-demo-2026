require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET in .env (at least 32 characters).");
  process.exit(1);
}
if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 12 characters) in .env.");
  process.exit(1);
}
if (isProduction) app.set("trust proxy", 1);

const dataDir = path.join(__dirname, "data");
require("fs").mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "gym.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS enquiries (id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL, email TEXT, message TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS members (id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL, email TEXT, plan TEXT NOT NULL, status TEXT DEFAULT 'Pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS payments (id INTEGER PRIMARY KEY, member_id INTEGER, provider_order_id TEXT, amount INTEGER NOT NULL, status TEXT DEFAULT 'Created', created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(member_id) REFERENCES members(id));
`);
const adminEmail = process.env.ADMIN_EMAIL.toLowerCase().trim();
const existing = db.prepare("SELECT id FROM admins WHERE email=?").get(adminEmail);
if (!existing) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO admins(email,password_hash) VALUES(?,?)").run(adminEmail, hash);
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    imgSrc: ["'self'", "data:", "https:"],
    scriptSrc: ["'self'", "https://checkout.razorpay.com"],
    connectSrc: ["'self'"]
  }
}}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir }),
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: isProduction, sameSite: "lax", maxAge: 2 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const formLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const plans = { starter: 99900, pro: 249900, elite: 449900, annual: 799900 };
const clean = (v, max=120) => String(v || "").trim().replace(/[<>]/g, "").slice(0, max);
const validPhone = v => /^[0-9+()\\-\\s]{8,20}$/.test(v || "");
function requireAdmin(req,res,next) {
  if (!req.session.adminId) return res.status(401).json({ error: "Please sign in." });
  next();
}
function csrf(req,res,next) {
  if (["POST","PUT","DELETE"].includes(req.method)) {
    const token = req.get("x-csrf-token");
    if (!req.session.csrfToken || token !== req.session.csrfToken) return res.status(403).json({error:"Security token expired. Refresh and try again."});
  }
  next();
}
app.get("/api/config", (req,res) => res.json({ paymentEnabled: !!(process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET), keyId: process.env.RAZORPAY_KEY_ID || null }));
app.post("/api/enquiry", formLimiter, (req,res) => {
  const name=clean(req.body.name,80), phone=clean(req.body.phone,20), email=clean(req.body.email,120), message=clean(req.body.message,1000);
  if (!name || !validPhone(phone)) return res.status(400).json({error:"Enter a name and valid phone number."});
  db.prepare("INSERT INTO enquiries(name,phone,email,message) VALUES(?,?,?,?)").run(name,phone,email,message);
  res.json({ok:true, message:"Thank you! Your enquiry has been received."});
});
app.post("/api/register", formLimiter, (req,res) => {
  const name=clean(req.body.name,80), phone=clean(req.body.phone,20), email=clean(req.body.email,120), plan=clean(req.body.plan,20).toLowerCase();
  if (!name || !validPhone(phone) || !plans[plan]) return res.status(400).json({error:"Check your details and select a valid plan."});
  const result=db.prepare("INSERT INTO members(name,phone,email,plan) VALUES(?,?,?,?)").run(name,phone,email,plan);
  res.json({ok:true, memberId:result.lastInsertRowid, message:"Registration received. The owner will confirm your membership."});
});
app.post("/api/payment/order", formLimiter, async (req,res) => {
  if (!process.env.RAZORPAY_KEY_ID || !process.env.RAZORPAY_KEY_SECRET) return res.status(503).json({error:"Online payment is not configured. This demo is accepting registrations only."});
  const plan=clean(req.body.plan,20).toLowerCase();
  if (!plans[plan]) return res.status(400).json({error:"Invalid plan."});
  try {
    const auth=Buffer.from(process.env.RAZORPAY_KEY_ID+":"+process.env.RAZORPAY_KEY_SECRET).toString("base64");
    const response=await fetch("https://api.razorpay.com/v1/orders", {method:"POST",headers:{"Authorization":"Basic "+auth,"Content-Type":"application/json"},body:JSON.stringify({amount:plans[plan],currency:"INR",receipt:"iff_"+Date.now()})});
    const order=await response.json();
    if (!response.ok) return res.status(502).json({error:"Payment provider could not create an order."});
    res.json({orderId:order.id, amount:order.amount, currency:order.currency, keyId:process.env.RAZORPAY_KEY_ID});
  } catch(e) { res.status(502).json({error:"Payment service temporarily unavailable."}); }
});
app.post("/api/payment/verify", formLimiter, (req,res) => {
  if (!process.env.RAZORPAY_KEY_SECRET) return res.status(503).json({error:"Payments are not enabled."});
  const {razorpay_order_id,razorpay_payment_id,razorpay_signature,memberId,plan}=req.body;
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature || !plans[plan]) return res.status(400).json({error:"Missing payment details."});
  const expected=crypto.createHmac("sha256",process.env.RAZORPAY_KEY_SECRET).update(razorpay_order_id+"|"+razorpay_payment_id).digest("hex");
  if (!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(String(razorpay_signature)))) return res.status(400).json({error:"Payment verification failed."});
  const member=db.prepare("SELECT id FROM members WHERE id=?").get(Number(memberId));
  if (!member) return res.status(404).json({error:"Registration not found."});
  db.prepare("UPDATE members SET status='Paid' WHERE id=?").run(member.id);
  db.prepare("INSERT INTO payments(member_id,provider_order_id,amount,status) VALUES(?,?,?,'Verified')").run(member.id,razorpay_order_id,plans[plan]);
  res.json({ok:true});
});
app.get("/api/admin/csrf", (req,res) => {
  req.session.csrfToken ||= crypto.randomBytes(32).toString("hex");
  res.json({token:req.session.csrfToken});
});
app.post("/api/admin/login", authLimiter, csrf, (req,res) => {
  const email=clean(req.body.email,120).toLowerCase(), password=String(req.body.password||"");
  const admin=db.prepare("SELECT * FROM admins WHERE email=?").get(email);
  if (!admin || !bcrypt.compareSync(password,admin.password_hash)) return res.status(401).json({error:"Incorrect login details."});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:"Could not start secure session."});
    req.session.adminId=admin.id;
    req.session.csrfToken=crypto.randomBytes(32).toString("hex");
    res.json({ok:true, token:req.session.csrfToken});
  });
});
app.get("/api/admin/me", requireAdmin, (req,res)=>res.json({email:adminEmail, token:req.session.csrfToken}));
app.post("/api/admin/logout", requireAdmin, csrf, (req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/admin/summary", requireAdmin, (req,res)=>{
  const counts={
    enquiries:db.prepare("SELECT COUNT(*) n FROM enquiries").get().n,
    members:db.prepare("SELECT COUNT(*) n FROM members").get().n,
    paid:db.prepare("SELECT COUNT(*) n FROM members WHERE status='Paid'").get().n
  };
  const enquiries=db.prepare("SELECT * FROM enquiries ORDER BY id DESC LIMIT 100").all();
  const members=db.prepare("SELECT * FROM members ORDER BY id DESC LIMIT 100").all();
  res.json({counts,enquiries,members});
});
app.patch("/api/admin/member/:id", requireAdmin, csrf, (req,res)=>{
  const status=["Pending","Paid","Active","Cancelled"].includes(req.body.status)?req.body.status:null;
  if (!status) return res.status(400).json({error:"Invalid status."});
  const result=db.prepare("UPDATE members SET status=? WHERE id=?").run(status,Number(req.params.id));
  if (!result.changes) return res.status(404).json({error:"Member not found."});
  res.json({ok:true});
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`IRON FORCE FITNESS running on http://localhost:${PORT}`));
