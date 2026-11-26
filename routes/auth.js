const express = require('express');
const bcrypt = require('bcrypt');
const { db, logActivity } = require('../db/database');
const { checkAuth, authLimiter } = require('../middleware/auth');

const router = express.Router();

router.post('/api/login', authLimiter, (req, res) => {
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

router.get('/api/logout', (req, res) => {
    if (req.session.username) logActivity(req.session.username, "LOGOUT", "Logged out");
    req.session.destroy(() => res.redirect('/login.html'));
});

router.get('/api/user-info', checkAuth, (req, res) => {
    res.json({ username: req.session.username, role: req.session.role });
});

router.post('/api/change-password', checkAuth, authLimiter, async (req, res) => {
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

module.exports = router;
