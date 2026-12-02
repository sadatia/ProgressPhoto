const express = require('express');
const bcrypt = require('bcrypt');
const { db, logActivity } = require('../db/database');
const { checkAuth, requireRole } = require('../middleware/auth');

const router = express.Router();
const VALID_ROLES = ['admin', 'engineer', 'viewer'];

router.get('/api/users', checkAuth, requireRole(['admin']), (req, res) => {
    db.all("SELECT id, username, role FROM users", [], (err, rows) => res.json(rows || []));
});

router.post('/api/users', checkAuth, requireRole(['admin']), async (req, res) => {
    const username = String(req.body.username || '').trim();
    const { password, role } = req.body;
    if (!username || !password || password.length < 6 || !VALID_ROLES.includes(role)) {
        return res.status(400).send("Invalid input");
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    db.run("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", [username, hashedPassword, role], (err) => {
        if (err) return res.status(400).send("User exists");
        logActivity(req.session.username, "USER_ADD", `Created user: ${username} (${role})`);
        res.send("OK");
    });
});

router.post('/api/change-role', checkAuth, requireRole(['admin']), (req, res) => {
    const { id, newRole } = req.body;
    if (!VALID_ROLES.includes(newRole)) return res.status(400).send("Invalid role");

    db.get("SELECT username FROM users WHERE id = ?", [id], (err, user) => {
        if (!user) return res.status(404).send("User not found");
        if (user.username === 'admin' || user.username === req.session.username) {
            return res.status(400).send("Cannot change core admin or your own active role");
        }
        db.run("UPDATE users SET role = ? WHERE id = ?", [newRole, id], (err) => {
            if (err) return res.status(500).send("Database Error");
            logActivity(req.session.username, "ROLE_CHANGE", `Updated ${user.username} (UID ${id}) to role: ${newRole}`);
            res.send("OK");
        });
    });
});

router.post('/api/delete-user', checkAuth, requireRole(['admin']), (req, res) => {
    db.get("SELECT username FROM users WHERE id = ?", [req.body.id], (err, user) => {
        if (!user) return res.status(404).send("User not found");
        if (user.username === 'admin' || user.username === req.session.username) {
            return res.status(400).send("Cannot delete core admin or your own active account");
        }
        db.run("DELETE FROM users WHERE id = ? AND username != 'admin'", [req.body.id], () => {
            logActivity(req.session.username, "USER_DELETE", `Deleted user: ${user.username} (UID ${req.body.id})`);
            res.send("OK");
        });
    });
});

router.post('/api/reset-password', checkAuth, requireRole(['admin']), async (req, res) => {
    const { id, newPassword } = req.body;
    if (!newPassword || newPassword.length < 6) return res.status(400).send("Password too short");

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    db.run("UPDATE users SET password = ? WHERE id = ?", [hashedPassword, id], (err) => {
        if (err) return res.status(500).send("Error");
        logActivity(req.session.username, "PASSWORD_RESET", `Updated pass for UID: ${id}`);
        res.send("OK");
    });
});

router.get('/api/logs', checkAuth, requireRole(['admin']), (req, res) => {
    db.all("SELECT * FROM activity_log ORDER BY timestamp DESC LIMIT 200", [], (err, rows) => res.json(rows || []));
});

router.get('/api/categories', checkAuth, (req, res) => {
    db.all("SELECT * FROM categories", [], (err, rows) => res.json(rows || []));
});

router.post('/api/categories', checkAuth, requireRole(['admin']), (req, res) => {
    const name = String(req.body.name || '').trim();
    if (!name) return res.status(400).send("Category name required");
    db.run("INSERT OR IGNORE INTO categories (name) VALUES (?)", [name], () => {
        logActivity(req.session.username, "CATEGORY_ADD", `Added: ${name}`);
        res.send("OK");
    });
});

router.post('/api/delete-category', checkAuth, requireRole(['admin']), (req, res) => {
    const name = String(req.body.name || '').trim();
    db.run("DELETE FROM categories WHERE name = ?", [name], () => {
        logActivity(req.session.username, "CATEGORY_DELETE", `Deleted: ${name}`);
        res.send("OK");
    });
});

module.exports = router;
