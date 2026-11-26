const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const dbPath = path.join(__dirname, '..', 'photos.db');
const db = new sqlite3.Database(dbPath);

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

    ['Area A', 'Area B', 'Access Road'].forEach(zone => {
        db.run("INSERT OR IGNORE INTO categories (name) VALUES (?)", [zone]);
    });

    db.run("ALTER TABLE photos ADD COLUMN is_3d INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE photos ADD COLUMN thumb_path TEXT", () => {});
});

function logActivity(username, action, details) {
    db.run("INSERT INTO activity_log (username, action, details) VALUES (?, ?, ?)", [username, action, details]);
}

module.exports = { db, logActivity };
