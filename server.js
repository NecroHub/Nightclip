const express     = require("express");
const multer      = require("multer");
const path        = require("path");
const fs          = require("fs");
const crypto      = require("crypto");
const bcrypt      = require("bcryptjs");
const jwt         = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const { v4: uuid } = require("uuid");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "nightclips_dev_secret_change_me";

// ─── PATHS ───────────────────────────────────────────────────────────────────
const DATA_DIR    = path.join(__dirname, "data");
const UPLOADS_DIR = path.join(__dirname, "uploads");

[DATA_DIR, UPLOADS_DIR].forEach(d => {
  if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
});

const DB_FILES = {
  users:     path.join(DATA_DIR, "users.json"),
  uploads:   path.join(DATA_DIR, "uploads.json"),
  comments:  path.join(DATA_DIR, "comments.json"),
  watches:   path.join(DATA_DIR, "watches.json"),
  views:     path.join(DATA_DIR, "views.json"),
  reactions: path.join(DATA_DIR, "reactions.json"),
};

Object.values(DB_FILES).forEach(f => {
  if (!fs.existsSync(f)) fs.writeFileSync(f, "[]");
});

// ─── DB HELPERS ──────────────────────────────────────────────────────────────
function read(key)        { return JSON.parse(fs.readFileSync(DB_FILES[key], "utf8")); }
function write(key, data) { fs.writeFileSync(DB_FILES[key], JSON.stringify(data, null, 2)); }
function now()            { return new Date().toISOString(); }

// ─── MULTER ──────────────────────────────────────────────────────────────────
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename:    (req, file, cb) => {
    const safe = file.originalname.replace(/[^a-z0-9.\-_]/gi, "_");
    cb(null, `${Date.now()}_${safe}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 500 * 1024 * 1024 }, // 500MB
  fileFilter: (req, file, cb) => {
    const allowed = /video\/|image\//;
    cb(null, allowed.test(file.mimetype));
  },
});

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));
app.use("/uploads", express.static(UPLOADS_DIR));

function authMiddleware(req, res, next) {
  const token = req.cookies?.token || req.headers.authorization?.replace("Bearer ", "");
  if (!token) { req.user = null; return next(); }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
  } catch { req.user = null; }
  next();
}

function requireAuth(req, res, next) {
  authMiddleware(req, res, () => {
    if (!req.user) return res.status(401).json({ error: "Not logged in" });
    next();
  });
}

app.use(authMiddleware);

// ─── AUTH ROUTES ─────────────────────────────────────────────────────────────
app.post("/api/signup", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: "Username and password required" });
  if (username.length < 2 || username.length > 30) return res.status(400).json({ error: "Username must be 2–30 chars" });
  if (!/^[a-zA-Z0-9_]+$/.test(username)) return res.status(400).json({ error: "Username: letters, numbers, underscores only" });

  const users = read("users");
  if (users.find(u => u.username.toLowerCase() === username.toLowerCase()))
    return res.status(400).json({ error: "Username already taken" });

  const hashed = await bcrypt.hash(password, 10);
  const user = { id: uuid(), username, password: hashed, description: "", profile_pic: null, created_at: now() };
  users.push(user);
  write("users", users);

  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: "30d" });
  res.cookie("token", token, { httpOnly: true, maxAge: 30 * 24 * 60 * 60 * 1000, sameSite: "lax" });
  res.json({ id: user.id, username: user.username });
});

app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;
  const users = read("users");
  const user  = users.find(u => u.username.toLowerCase() === username?.toLowerCase());
  if (!user || !(await bcrypt.compare(password, user.password)))
    return res.status(401).json({ error: "Invalid username or password" });

  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: "30d" });
  res.cookie("token", token, { httpOnly: true, maxAge: 30 * 24 * 60 * 60 * 1000, sameSite: "lax" });
  res.json({ id: user.id, username: user.username });
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("token");
  res.json({ ok: true });
});

app.get("/api/me", (req, res) => {
  if (!req.user) return res.json(null);
  const users = read("users");
  const user  = users.find(u => u.id === req.user.id);
  if (!user) return res.json(null);
  const { password: _, ...safe } = user;
  res.json(safe);
});

// ─── USER ROUTES ─────────────────────────────────────────────────────────────
app.get("/api/users", (req, res) => {
  const { search } = req.query;
  let users = read("users");
  if (search) users = users.filter(u => u.username.toLowerCase().includes(search.toLowerCase()));
  res.json(users.map(({ password: _, ...u }) => u));
});

app.get("/api/users/:id", (req, res) => {
  const users = read("users");
  const user  = users.find(u => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: "User not found" });
  const { password: _, ...safe } = user;

  const watches  = read("watches");
  const uploads  = read("uploads");
  const views    = read("views");
  const reactions = read("reactions");
  const myUploads = uploads.filter(u => u.user_id === user.id);
  const uploadIds = myUploads.map(u => u.id);

  safe.watcher_count = watches.filter(w => w.channel_id === user.id).length;
  safe.upload_count  = myUploads.length;
  safe.total_views   = views.filter(v => uploadIds.includes(v.upload_id)).length;
  safe.total_likes   = reactions.filter(r => uploadIds.includes(r.upload_id) && r.value === 1).length;
  res.json(safe);
});

app.patch("/api/me", requireAuth, upload.single("profile_pic"), async (req, res) => {
  const users = read("users");
  const idx   = users.findIndex(u => u.id === req.user.id);
  if (idx === -1) return res.status(404).json({ error: "User not found" });

  const { username, description } = req.body;
  if (username) {
    if (!/^[a-zA-Z0-9_]+$/.test(username)) return res.status(400).json({ error: "Invalid username" });
    const taken = users.find(u => u.username.toLowerCase() === username.toLowerCase() && u.id !== req.user.id);
    if (taken) return res.status(400).json({ error: "Username already taken" });
    users[idx].username = username;
  }
  if (description !== undefined) users[idx].description = description;
  if (req.file) users[idx].profile_pic = req.file.filename;

  write("users", users);
  const { password: _, ...safe } = users[idx];
  res.json(safe);
});

app.delete("/api/me", requireAuth, (req, res) => {
  const userId  = req.user.id;
  const uploads = read("uploads").filter(u => u.user_id === userId);
  uploads.forEach(u => {
    const fp = path.join(UPLOADS_DIR, u.file_path);
    if (fs.existsSync(fp)) fs.unlinkSync(fp);
    if (u.thumbnail_path) {
      const tp = path.join(UPLOADS_DIR, u.thumbnail_path);
      if (fs.existsSync(tp) && u.thumbnail_path !== u.file_path) fs.unlinkSync(tp);
    }
  });
  const uploadIds = new Set(uploads.map(u => u.id));

  write("uploads",   read("uploads").filter(u => u.user_id !== userId));
  write("comments",  read("comments").filter(c => c.user_id !== userId && !uploadIds.has(c.upload_id)));
  write("watches",   read("watches").filter(w => w.channel_id !== userId && w.watcher_id !== userId));
  write("views",     read("views").filter(v => !uploadIds.has(v.upload_id)));
  write("reactions", read("reactions").filter(r => r.user_id !== userId && !uploadIds.has(r.upload_id)));
  write("users",     read("users").filter(u => u.id !== userId));

  res.clearCookie("token");
  res.json({ ok: true });
});

// ─── WATCH / FOLLOW ROUTES ───────────────────────────────────────────────────
app.get("/api/users/:id/watching", requireAuth, (req, res) => {
  const watches = read("watches");
  const following = watches.some(w => w.channel_id === req.params.id && w.watcher_id === req.user.id);
  res.json({ following });
});

app.post("/api/users/:id/watch", requireAuth, (req, res) => {
  const channelId = req.params.id;
  if (channelId === req.user.id) return res.status(400).json({ error: "Cannot follow yourself" });

  const watches = read("watches");
  const idx     = watches.findIndex(w => w.channel_id === channelId && w.watcher_id === req.user.id);

  if (idx !== -1) {
    watches.splice(idx, 1);
    write("watches", watches);
    return res.json({ following: false });
  }
  watches.push({ id: uuid(), channel_id: channelId, watcher_id: req.user.id, created_at: now() });
  write("watches", watches);
  res.json({ following: true });
});

// ─── UPLOAD ROUTES ───────────────────────────────────────────────────────────
app.get("/api/uploads", (req, res) => {
  const { user_id, search, page = 1, limit = 12 } = req.query;
  let uploads = read("uploads");

  if (user_id) uploads = uploads.filter(u => u.user_id === user_id);
  if (search)  uploads = uploads.filter(u => u.title.toLowerCase().includes(search.toLowerCase()));

  uploads = uploads.sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

  const users    = read("users");
  const views    = read("views");
  const userMap  = Object.fromEntries(users.map(u => [u.id, { username: u.username, profile_pic: u.profile_pic }]));

  const total    = uploads.length;
  const pageNum  = parseInt(page);
  const limitNum = parseInt(limit);
  const paged    = uploads.slice((pageNum - 1) * limitNum, pageNum * limitNum);

  const enriched = paged.map(u => ({
    ...u,
    uploader:   userMap[u.user_id] || null,
    view_count: views.filter(v => v.upload_id === u.id).length,
  }));

  res.json({ uploads: enriched, total, page: pageNum, pages: Math.ceil(total / limitNum) });
});

app.get("/api/uploads/:id", (req, res) => {
  const uploads = read("uploads");
  const upload  = uploads.find(u => u.id === req.params.id);
  if (!upload) return res.status(404).json({ error: "Not found" });

  const users     = read("users");
  const views     = read("views");
  const reactions = read("reactions");
  const uploader  = users.find(u => u.id === upload.user_id);
  const watches   = read("watches");

  const likes    = reactions.filter(r => r.upload_id === upload.id && r.value === 1).length;
  const dislikes = reactions.filter(r => r.upload_id === upload.id && r.value === -1).length;
  let myReaction = null;
  if (req.user) {
    const mine = reactions.find(r => r.upload_id === upload.id && r.user_id === req.user.id);
    myReaction = mine?.value ?? null;
  }

  res.json({
    ...upload,
    uploader: uploader ? { id: uploader.id, username: uploader.username, profile_pic: uploader.profile_pic,
      watcher_count: watches.filter(w => w.channel_id === uploader.id).length } : null,
    view_count:  views.filter(v => v.upload_id === upload.id).length,
    likes, dislikes, my_reaction: myReaction,
  });
});

app.post("/api/uploads", requireAuth, upload.fields([
  { name: "file", maxCount: 1 },
  { name: "thumbnail", maxCount: 1 },
]), (req, res) => {
  const file      = req.files?.file?.[0];
  const thumbFile = req.files?.thumbnail?.[0];
  const { title, description } = req.body;

  if (!file)  return res.status(400).json({ error: "No file uploaded" });
  if (!title) return res.status(400).json({ error: "Title required" });

  const uploads = read("uploads");
  const newUpload = {
    id:             uuid(),
    user_id:        req.user.id,
    title:          title.trim(),
    description:    (description || "").trim(),
    file_name:      file.originalname,
    file_path:      file.filename,
    file_type:      file.mimetype,
    file_size:      file.size,
    thumbnail_path: thumbFile ? thumbFile.filename : (file.mimetype.startsWith("image") ? file.filename : null),
    created_at:     now(),
  };
  uploads.push(newUpload);
  write("uploads", uploads);
  res.json(newUpload);
});

app.delete("/api/uploads/:id", requireAuth, (req, res) => {
  const uploads = read("uploads");
  const idx     = uploads.findIndex(u => u.id === req.params.id && u.user_id === req.user.id);
  if (idx === -1) return res.status(404).json({ error: "Not found or not yours" });

  const upload = uploads[idx];
  const fp = path.join(UPLOADS_DIR, upload.file_path);
  if (fs.existsSync(fp)) fs.unlinkSync(fp);
  if (upload.thumbnail_path && upload.thumbnail_path !== upload.file_path) {
    const tp = path.join(UPLOADS_DIR, upload.thumbnail_path);
    if (fs.existsSync(tp)) fs.unlinkSync(tp);
  }

  uploads.splice(idx, 1);
  write("uploads", uploads);

  write("comments",  read("comments").filter(c => c.upload_id !== upload.id));
  write("views",     read("views").filter(v => v.upload_id !== upload.id));
  write("reactions", read("reactions").filter(r => r.upload_id !== upload.id));

  res.json({ ok: true });
});

// ─── VIEWS ───────────────────────────────────────────────────────────────────
app.post("/api/uploads/:id/view", (req, res) => {
  const views = read("views");
  views.push({ id: uuid(), upload_id: req.params.id, user_id: req.user?.id || null, viewed_at: now() });
  write("views", views);
  res.json({ ok: true });
});

// ─── REACTIONS ───────────────────────────────────────────────────────────────
app.post("/api/uploads/:id/react", requireAuth, (req, res) => {
  const { value } = req.body; // 1 or -1
  if (![1, -1].includes(value)) return res.status(400).json({ error: "Invalid value" });

  const reactions = read("reactions");
  const idx       = reactions.findIndex(r => r.upload_id === req.params.id && r.user_id === req.user.id);

  if (idx !== -1 && reactions[idx].value === value) {
    reactions.splice(idx, 1);
    write("reactions", reactions);
  } else if (idx !== -1) {
    reactions[idx].value = value;
    write("reactions", reactions);
  } else {
    reactions.push({ id: uuid(), upload_id: req.params.id, user_id: req.user.id, value, created_at: now() });
    write("reactions", reactions);
  }

  const fresh    = read("reactions").filter(r => r.upload_id === req.params.id);
  const mine     = fresh.find(r => r.user_id === req.user.id);
  res.json({
    likes:       fresh.filter(r => r.value === 1).length,
    dislikes:    fresh.filter(r => r.value === -1).length,
    my_reaction: mine?.value ?? null,
  });
});

// ─── COMMENTS ────────────────────────────────────────────────────────────────
app.get("/api/uploads/:id/comments", (req, res) => {
  const comments = read("comments").filter(c => c.upload_id === req.params.id)
    .sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
  const users   = read("users");
  const userMap = Object.fromEntries(users.map(u => [u.id, { username: u.username, profile_pic: u.profile_pic }]));
  res.json(comments.map(c => ({ ...c, author: userMap[c.user_id] || null })));
});

app.post("/api/uploads/:id/comments", requireAuth, (req, res) => {
  const { content } = req.body;
  if (!content?.trim()) return res.status(400).json({ error: "Empty comment" });

  const users  = read("users");
  const author = users.find(u => u.id === req.user.id);

  const comment = { id: uuid(), upload_id: req.params.id, user_id: req.user.id,
    content: content.trim(), created_at: now() };
  const comments = read("comments");
  comments.push(comment);
  write("comments", comments);
  res.json({ ...comment, author: { username: author?.username, profile_pic: author?.profile_pic } });
});

app.delete("/api/comments/:id", requireAuth, (req, res) => {
  const comments = read("comments");
  const idx      = comments.findIndex(c => c.id === req.params.id && c.user_id === req.user.id);
  if (idx === -1) return res.status(404).json({ error: "Not found" });
  comments.splice(idx, 1);
  write("comments", comments);
  res.json({ ok: true });
});

// ─── SERVE SPA ───────────────────────────────────────────────────────────────
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, () => {
  console.log(`NightClips running on http://localhost:${PORT}`);
});
