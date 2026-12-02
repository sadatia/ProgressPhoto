require('dotenv').config({ path: require('path').join(__dirname, '.env') });
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const helmet = require('helmet');
const compression = require('compression');
const path = require('path');
const fs = require('fs');

const { checkAuth, verifySameOrigin, apiLimiter } = require('./middleware/auth');
const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');
const photoRoutes = require('./routes/photos');

const app = express();

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false, referrerPolicy: { policy: 'strict-origin-when-cross-origin' } }));
app.use(compression());
app.use(express.json({ limit: '2mb' }));

if (!fs.existsSync(path.join(__dirname, 'temp'))) {
    fs.mkdirSync(path.join(__dirname, 'temp'), { recursive: true });
}

app.use(session({
    store: new SQLiteStore({ db: 'sessions.db', dir: __dirname }),
    secret: process.env.SESSION_SECRET || 'fallback-change-me-immediately',
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 7 * 24 * 60 * 60 * 1000,
        httpOnly: true,
        secure: 'auto',
        sameSite: 'strict'
    }
}));

// Mount Modular Routes & Security Guards
app.use(verifySameOrigin);
app.use('/api', apiLimiter);
app.use('/upload', apiLimiter);
app.use(authRoutes);
app.use(adminRoutes);
app.use(photoRoutes);

// Static Files & Protected SPA Fallback
app.use(express.static('public'));
app.use('/uploads', checkAuth, express.static('uploads', { maxAge: '7d', setHeaders: (res) => { res.setHeader('X-Content-Type-Options', 'nosniff'); } }));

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
            if (fs.existsSync(indexPath)) return res.sendFile(indexPath);
        }
        res.status(404).send("Page Not Found");
    } catch (routeErr) {
        res.status(500).send("An internal server error occurred.");
    }
});

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '127.0.0.1';
app.listen(PORT, HOST, () => console.log(`MPDP System Live on http://${HOST}:${PORT}`));
