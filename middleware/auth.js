const rateLimit = require('express-rate-limit');

function checkAuth(req, res, next) {
    if (req.session && req.session.loggedIn) return next();
    if (req.originalUrl.startsWith('/api') || req.originalUrl === '/upload') {
        return res.status(401).json({ message: "Auth Required" });
    }
    return res.redirect('/login.html');
}

function requireRole(roles) {
    return (req, res, next) => {
        if (!req.session || !roles.includes(req.session.role)) {
            return res.status(403).send("Forbidden");
        }
        next();
    };
}

function verifySameOrigin(req, res, next) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const origin = req.get('origin');
    const host = req.get('host');
    if (origin) {
        try {
            const originHost = new URL(origin).host;
            if (originHost !== host) {
                return res.status(403).json({ error: "Cross-origin request blocked" });
            }
        } catch (e) {
            return res.status(403).json({ error: "Invalid origin header" });
        }
    }
    next();
}

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    message: { success: false, message: "Too many login attempts. Try again in 15 minutes." },
    standardHeaders: true,
    legacyHeaders: false
});

const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 120,
    message: { error: "Too many requests. Please slow down." },
    standardHeaders: true,
    legacyHeaders: false
});

module.exports = { checkAuth, requireRole, verifySameOrigin, authLimiter, apiLimiter };
