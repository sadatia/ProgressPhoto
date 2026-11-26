require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const compression = require('compression');
const multer = require('multer');
const ExifReader = require('exifreader');
const sqlite3 = require('sqlite3').verbose();
const sharp = require('sharp');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcrypt');

const app = express();

// --- TRUST PROXY FOR CLOUDFLARE TUNNEL ---
app.set('trust proxy', 1);

// --- SECURITY HEADERS (Configured for Leaflet, Pannellum, Model-Viewer CDNs) ---
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false
}));

app.use(compression());
app.use(express.json({ limit: '2mb' }));

// Ensure temp directory exists
if (!fs.existsSync(path.join(__dirname, 'temp'))) {
    fs.mkdirSync(path.join(__dirname, 'temp'), { recursive: true });
}

const upload = multer({
    dest: 'temp/',
    limits: { fileSize: 150 * 1024 * 1024 } // 150MB max for 360 panos & .glb models
});

// --- DATABASE SETUP & WAL PERFORMANCE TUNING ---
const db = new sqlite3.Database('./photos.db');

db.serialize(() => {
    db.run("PRAGMA journal_mode = WAL;");
    db.run("PRAGMA synchronous = NORMAL;");
    db.run("PRAGMA busy_timeout = 5000;");

    db.run("CREATE TABLE IF NOT EXISTS photos (id INTEGER PRIMARY KEY, path TEXT, lat REAL, lng REAL, date TEXT, category TEXT, uploaded_by TEXT)");
    db.run("CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY, name TEXT UNIQUE)");

    db.run(`CREATE TABLE IF NOT EXISTS activity_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        username TEXT,
        action TEXT,
        details TEXT
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT
    )`);

    db.run("CREATE INDEX IF NOT EXISTS idx_date ON photos(date)");
    db.run("CREATE INDEX IF NOT EXISTS idx_category ON photos(category)");

    // Seed default site zones
    ['Area A', 'Area B', 'Access Road'].forEach(zone => {
        db.run("INSERT OR IGNORE INTO categories (name) VALUES (?)", [zone]);
    });

    // Safe schema migrations
    db.run("ALTER TABLE photos ADD COLUMN is_3d INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE photos ADD COLUMN thumb_path TEXT", () => {});
});

// --- PERSISTENT SQLITE SESSION STORE ---
app.use(session({
    store: new SQLiteStore({ db: 'sessions.db', dir: __dirname }),
    secret: process.env.SESSION_SECRET || 'fallback-change-me-immediately',
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days persistent login
        httpOnly: true,
        secure: 'auto',
        sameSite: 'lax'
    }
}));

// --- RATE LIMITERS ---
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 15, // Max 15 login attempts per IP
    message: { success: false, message: "Too many login attempts. Try again in 15 minutes." },
    standardHeaders: true,
    legacyHeaders: false
});

// --- MIDDLEWARE ---
function checkAuth(req, res, next) {
    if (req.session && req.session.loggedIn) return next();
    if (req.url.startsWith('/api') || req.url === '/upload') {
        return res.status(401).json({ message: "Auth Required" });
    }
    return res.redirect('/login.html');
}

function logActivity(username, action, details) {
    db.run("INSERT INTO activity_log (username, action, details) VALUES (?, ?, ?)", [username, action, details]);
}

// --- USER & AUTH ROUTES ---

app.post('/api/login', authLimiter, (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ success: false, message: "Missing credentials" });

    db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
        if (err || !user) return res.status(401).json({ success: false, message: "Invalid credentials" });

        const match = await bcrypt.compare(password, user.password);
        if (match) {
            req.session.loggedIn = true;
            req.session.username = username;
            req.session.role = user.role;
            logActivity(username, "LOGIN", "Logged into system");
            res.json({ success: true });
        } else {
            res.status(401).json({ success: false, message: "Invalid credentials" });
        }
    });
});

app.get('/api/logout', (req, res) => {
    if (req.session.username) logActivity(req.session.username, "LOGOUT", "Logged out");
    req.session.destroy(() => {
        res.redirect('/login.html');
    });
});

app.get('/api/user-info', checkAuth, (req, res) => {
    res.json({ username: req.session.username, role: req.session.role });
});

app.post('/api/change-password', checkAuth, authLimiter, async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 6) return res.status(400).send("Password must be at least 6 characters");
    const username = req.session.username;

    db.get("SELECT password FROM users WHERE username = ?", [username], async (err, user) => {
        if (err || !user) return res.status(500).send("Server Error");

        const match = await bcrypt.compare(currentPassword, user.password);
        if (!match) return res.status(401).send("Current password incorrect");

        const hashedNewPassword = await bcrypt.hash(newPassword, 10);
        db.run("UPDATE users SET password = ? WHERE username = ?", [hashedNewPassword, username], (err) => {
            if (err) return res.status(500).send("Update failed");
            logActivity(username, "SELF_PASS_CHANGE", "User changed their own password");
            res.send("OK");
        });
    });
});

app.post('/api/change-role', checkAuth, (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    const { id, newRole } = req.body;
    if (!['admin', 'engineer', 'viewer'].includes(newRole)) return res.status(400).send("Invalid role");

    db.get("SELECT username FROM users WHERE id = ?", [id], (err, user) => {
        if (user && user.username === 'admin') {
            return res.status(400).send("Cannot change core admin role");
        }
        db.run("UPDATE users SET role = ? WHERE id = ?", [newRole, id], function (err) {
            if (err) return res.status(500).send("Database Error");
            logActivity(req.session.username, "ROLE_CHANGE", `Updated UID ${id} to role: ${newRole}`);
            res.send("OK");
        });
    });
});

// --- ADMIN ROUTES ---

app.get('/api/users', checkAuth, (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    db.all("SELECT id, username, role FROM users", [], (err, rows) => res.json(rows || []));
});

app.post('/api/users', checkAuth, async (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    const { username, password, role } = req.body;
    if (!username || !password || password.length < 6) return res.status(400).send("Invalid input");

    const hashedPassword = await bcrypt.hash(password, 10);
    db.run("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", [username, hashedPassword, role], (err) => {
        if (err) return res.status(400).send("User exists");
        logActivity(req.session.username, "USER_ADD", `Created user: ${username} (${role})`);
        res.send("OK");
    });
});

app.post('/api/delete-user', checkAuth, (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    const { id } = req.body;
    db.run("DELETE FROM users WHERE id = ? AND username != 'admin'", [id], () => {
        res.send("OK");
    });
});

app.post('/api/reset-password', checkAuth, async (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    const { id, newPassword } = req.body;
    if (!newPassword || newPassword.length < 6) return res.status(400).send("Password too short");

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    db.run("UPDATE users SET password = ? WHERE id = ?", [hashedPassword, id], function (err) {
        if (err) return res.status(500).send("Error");
        logActivity(req.session.username, "PASSWORD_RESET", `Updated pass for UID: ${id}`);
        res.send("OK");
    });
});

// --- PROJECT DATA ROUTES ---

app.get('/api/logs', checkAuth, (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    db.all("SELECT * FROM activity_log ORDER BY timestamp DESC LIMIT 200", [], (err, rows) => res.json(rows || []));
});

app.get('/api/categories', checkAuth, (req, res) => {
    db.all("SELECT * FROM categories", [], (err, rows) => res.json(rows || []));
});

app.post('/api/categories', checkAuth, (req, res) => {
    if (!req.body.name) return res.status(400).send("Category name required");
    db.run("INSERT OR IGNORE INTO categories (name) VALUES (?)", [req.body.name.trim()], () => {
        logActivity(req.session.username, "CATEGORY_ADD", `Added: ${req.body.name}`);
        res.send("OK");
    });
});

app.post('/api/delete-category', checkAuth, (req, res) => {
    if (req.session.role !== 'admin') return res.status(403).send("Forbidden");
    db.run("DELETE FROM categories WHERE name = ?", [req.body.name], function () {
        logActivity(req.session.username, "CATEGORY_DELETE", `Deleted: ${req.body.name}`);
        res.send("OK");
    });
});

// --- PHOTO UPLOAD & MANAGEMENT (WITH 300PX THUMBNAIL GENERATION) ---

app.post('/upload', checkAuth, upload.single('photo'), async (req, res) => {
    if (!req.file) return res.status(400).send("No file uploaded");

    const now = new Date();
    const monthFolder = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    const folderPath = path.join(__dirname, 'uploads', monthFolder);
    if (!fs.existsSync(folderPath)) fs.mkdirSync(folderPath, { recursive: true });

    const originalName = req.file.originalname;
    const safeBaseName = path.parse(originalName).name.replace(/[^a-zA-Z0-9_-]/g, '_');
    const fileExt = path.extname(originalName).toLowerCase();
    const is3DModel = ['.glb', '.gltf', '.obj'].includes(fileExt);

    try {
        let is3DAsset = is3DModel ? 1 : 0;
        let lat = null, lng = null;
        let pDate = req.body.manualDate ? (req.body.manualDate + " 12:00:00") : now.toISOString();

        const stamp = Date.now();
        const filename = `${stamp}-${safeBaseName}${is3DModel ? fileExt : '.webp'}`;
        const dbPath = `${monthFolder}/${filename}`;
        const finalPath = path.join(__dirname, 'uploads', dbPath);
        let dbThumbPath = null;

        if (is3DModel) {
            fs.renameSync(req.file.path, finalPath);
        } else {
            const imageMetadata = await sharp(req.file.path).metadata();
            const aspectRatio = imageMetadata.width / imageMetadata.height;
            const isPanoImage = aspectRatio >= 1.95 && aspectRatio <= 2.05;
            if (isPanoImage) is3DAsset = 1;

            try {
                const data = fs.readFileSync(req.file.path);
                const tags = ExifReader.load(data);
                lat = tags['GPSLatitude'] ? parseFloat(tags['GPSLatitude'].description) : null;
                lng = tags['GPSLongitude'] ? parseFloat(tags['GPSLongitude'].description) : null;
                if (!req.body.manualDate && tags['DateTimeOriginal']) {
                    pDate = tags['DateTimeOriginal'].description;
                }
            } catch (exifErr) { /* No EXIF markers */ }

            // 1. Generate Main Display Image (8192px for 360°, 1600px for 2D)
            let processor = sharp(req.file.path).rotate();
            if (isPanoImage) {
                processor = processor.resize(8192, null, { withoutEnlargement: true });
            } else {
                processor = processor.resize(1600, 1600, { fit: 'inside', withoutEnlargement: true });
            }
            await processor.webp({ quality: 80 }).toFile(finalPath);

            // 2. Generate Lightweight 300px Thumbnail for Fast Sidebar & Map Popups
            const thumbFilename = `thumb_${stamp}-${safeBaseName}.webp`;
            dbThumbPath = `${monthFolder}/${thumbFilename}`;
            const finalThumbPath = path.join(__dirname, 'uploads', dbThumbPath);

            await sharp(req.file.path)
                .rotate()
                .resize(320, 240, { fit: 'cover' })
                .webp({ quality: 70 })
                .toFile(finalThumbPath);
        }

        db.run(
            "INSERT INTO photos (path, thumb_path, lat, lng, date, category, uploaded_by, is_3d) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [dbPath, dbThumbPath, lat, lng, pDate, req.body.category, req.session.username, is3DAsset],
            function () {
                logActivity(req.session.username, "UPLOAD", `Uploaded asset to ${req.body.category} (3D/Pano: ${is3DAsset})`);
                res.json({ id: this.lastID, filename: dbPath, thumb: dbThumbPath, hasGPS: !!lat });
            }
        );
    } catch (e) {
        console.error("❌ Upload Pipeline Failure:", e);
        res.status(500).send(e.message);
    } finally {
        if (req.file && fs.existsSync(req.file.path)) {
            fs.unlinkSync(req.file.path);
        }
    }
});

app.post('/api/update-location', checkAuth, (req, res) => {
    const lat = parseFloat(req.body.lat);
    const lng = parseFloat(req.body.lng);
    if (isNaN(lat) || isNaN(lng)) return res.status(400).send("Invalid coordinates");

    db.run("UPDATE photos SET lat = ?, lng = ? WHERE id = ?", [lat, lng, req.body.id], () => {
        logActivity(req.session.username, "GPS_FIX", `Set GPS for photo ID: ${req.body.id}`);
        res.send("OK");
    });
});

app.get('/api/photos', checkAuth, (req, res) => {
    const { start, end, category } = req.query;
    let sql = "SELECT * FROM photos WHERE 1=1";
    const params = [];

    if (category && category !== 'All') {
        sql += " AND category = ?";
        params.push(category);
    }
    if (start && end) {
        sql += " AND REPLACE(SUBSTR(date, 1, 10), ':', '-') BETWEEN ? AND ?";
        params.push(start, end);
    }

    sql += " ORDER BY date DESC";
    db.all(sql, params, (err, rows) => {
        if (err) return res.status(500).json([]);
        res.json(rows || []);
    });
});

// --- SECURE DELETE (DB-VERIFIED PATHS ONLY, NO PATH TRAVERSAL) ---
app.post('/api/delete', checkAuth, (req, res) => {
    const allowedRoles = ['admin', 'engineer'];
    if (!allowedRoles.includes(req.session.role)) return res.status(403).send("Forbidden");

    const photoId = parseInt(req.body.id, 10);
    if (isNaN(photoId)) return res.status(400).send("Invalid ID");

    db.get("SELECT path, thumb_path FROM photos WHERE id = ?", [photoId], (err, row) => {
        if (err || !row) return res.status(404).send("Record not found");

        const uploadsRoot = path.resolve(__dirname, 'uploads');

        [row.path, row.thumb_path].forEach(relPath => {
            if (!relPath) return;
            const resolved = path.resolve(uploadsRoot, relPath);
            if (resolved.startsWith(uploadsRoot) && fs.existsSync(resolved)) {
                fs.unlinkSync(resolved);
            }
        });

        db.run("DELETE FROM photos WHERE id = ?", [photoId], (delErr) => {
            if (delErr) return res.status(500).send("Database Error");
            logActivity(req.session.username, "DELETE", `Deleted photo ID ${photoId}: ${row.path}`);
            res.send("OK");
        });
    });
});

// --- STATIC FILES & ROUTING ---
app.use(express.static('public'));
app.use('/uploads', checkAuth, express.static('uploads', { maxAge: '7d' }));

app.use((req, res, next) => {
    if (req.url.startsWith('/api') || req.url.startsWith('/upload')) return next();
    if (!req.session.loggedIn && req.path !== '/login.html') return res.redirect('/login.html');

    const publicRoot = path.resolve(__dirname, 'public');
    let requestedFile = req.path === '/' ? 'index.html' : req.path;
    if (requestedFile.startsWith('/')) requestedFile = requestedFile.substring(1);
    const fullPath = path.resolve(publicRoot, requestedFile);

    try {
        if (fullPath.startsWith(publicRoot) && fs.existsSync(fullPath) && fs.lstatSync(fullPath).isFile()) {
            return res.sendFile(fullPath);
        }

        if (req.session.loggedIn) {
            const indexPath = path.join(publicRoot, 'index.html');
            if (fs.existsSync(indexPath)) {
                return res.sendFile(indexPath);
            }
        }

        res.status(404).send("Page Not Found");
    } catch (routeErr) {
        res.status(500).send("An internal server error occurred.");
    }
});

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '127.0.0.1';
app.listen(PORT, HOST, () => console.log(`MPDP System Live on http://${HOST}:${PORT}`));
