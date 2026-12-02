const express = require('express');
const multer = require('multer');
const ExifReader = require('exifreader');
const sharp = require('sharp');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { db, logActivity } = require('../db/database');
const { checkAuth, requireRole } = require('../middleware/auth');

const router = express.Router();
const rootDir = path.join(__dirname, '..');

const upload = multer({
    dest: path.join(rootDir, 'temp'),
    limits: { fileSize: 150 * 1024 * 1024, files: 50 }
});

async function processSingleAsset(file, body, username) {
    const now = new Date();
    const monthFolder = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    const folderPath = path.join(rootDir, 'uploads', monthFolder);
    if (!fs.existsSync(folderPath)) fs.mkdirSync(folderPath, { recursive: true });

    const originalName = file.originalname;
    const safeBaseName = path.parse(originalName).name.replace(/[^a-zA-Z0-9_-]/g, '_');
    const fileExt = path.extname(originalName).toLowerCase();
    const allowedExts = ['.jpg', '.jpeg', '.png', '.webp', '.glb', '.gltf', '.obj'];
    if (!allowedExts.includes(fileExt)) {
        throw new Error(`Unsupported file type: ${fileExt}`);
    }
    const is3DModel = ['.glb', '.gltf', '.obj'].includes(fileExt);

    let is3DAsset = is3DModel ? 1 : 0;
    let lat = null, lng = null;
    let pDate = body.manualDate ? (body.manualDate + " 12:00:00") : now.toISOString();

    const uniqueSuffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const filename = `${uniqueSuffix}-${safeBaseName}${is3DModel ? fileExt : '.webp'}`;
    const dbPath = `${monthFolder}/${filename}`;
    const finalPath = path.join(rootDir, 'uploads', dbPath);
    let dbThumbPath = null;

    if (is3DModel) {
        fs.renameSync(file.path, finalPath);
    } else {
        const imageMetadata = await sharp(file.path, { limitInputPixels: 268402689 }).metadata();
        const aspectRatio = imageMetadata.width / imageMetadata.height;
        const isPanoImage = aspectRatio >= 1.95 && aspectRatio <= 2.05;
        if (isPanoImage) is3DAsset = 1;

        try {
            const data = fs.readFileSync(file.path);
            const tags = ExifReader.load(data);
            lat = tags['GPSLatitude'] ? parseFloat(tags['GPSLatitude'].description) : null;
            lng = tags['GPSLongitude'] ? parseFloat(tags['GPSLongitude'].description) : null;
            if (!body.manualDate && tags['DateTimeOriginal']) {
                pDate = tags['DateTimeOriginal'].description;
            }
        } catch (exifErr) { /* No EXIF markers */ }

        let processor = sharp(file.path, { limitInputPixels: 268402689 }).rotate();
        if (isPanoImage) {
            processor = processor.resize(8192, null, { withoutEnlargement: true });
        } else {
            processor = processor.resize(1600, 1600, { fit: 'inside', withoutEnlargement: true });
        }
        await processor.webp({ quality: 80 }).toFile(finalPath);

        const thumbFilename = `thumb_${uniqueSuffix}-${safeBaseName}.webp`;
        dbThumbPath = `${monthFolder}/${thumbFilename}`;
        const finalThumbPath = path.join(rootDir, 'uploads', dbThumbPath);

        await sharp(file.path, { limitInputPixels: 268402689 })
            .rotate()
            .resize(320, 240, { fit: 'cover' })
            .webp({ quality: 70 })
            .toFile(finalThumbPath);
    }

    // Apply fallback manual pin if EXIF GPS was absent
    const fallbackLat = parseFloat(body.fallbackLat);
    const fallbackLng = parseFloat(body.fallbackLng);
    if ((!lat || isNaN(lat)) && !isNaN(fallbackLat) && !isNaN(fallbackLng)) {
        lat = fallbackLat;
        lng = fallbackLng;
    }

    return new Promise((resolve, reject) => {
        db.run(
            "INSERT INTO photos (path, thumb_path, lat, lng, date, category, uploaded_by, is_3d) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [dbPath, dbThumbPath, lat, lng, pDate, body.category, username, is3DAsset],
            function (err) {
                if (err) return reject(err);
                resolve({ id: this.lastID, filename: dbPath, thumb: dbThumbPath, hasGPS: !!lat });
            }
        );
    });
}

// Accepts both 'photos' (array) and 'photo' (single/array)
const uploadFields = upload.fields([
    { name: 'photos', maxCount: 50 },
    { name: 'photo', maxCount: 50 }
]);

router.post('/upload', checkAuth, requireRole(['admin', 'engineer']), (req, res) => {
    uploadFields(req, res, async (multerErr) => {
        if (multerErr) {
            console.error("❌ Multer Upload Error:", multerErr);
            return res.status(400).json({ error: multerErr.message });
        }

        const files = [
            ...((req.files && req.files['photos']) || []),
            ...((req.files && req.files['photo']) || [])
        ];

        if (!files.length) {
            return res.status(400).json({ error: "No files received by server." });
        }

        const results = [];
        const errors = [];

        for (const file of files) {
            try {
                const saved = await processSingleAsset(file, req.body, req.session.username);
                results.push(saved);
            } catch (err) {
                console.error(`❌ Failed processing ${file.originalname}:`, err);
                errors.push({ file: file.originalname, error: err.message });
            } finally {
                if (file && fs.existsSync(file.path)) {
                    fs.unlinkSync(file.path);
                }
            }
        }

        if (results.length > 0) {
            logActivity(req.session.username, "UPLOAD", `Uploaded ${results.length} asset(s) to ${req.body.category}`);
        }

        if (results.length === 0 && errors.length > 0) {
            return res.status(500).json({ error: errors[0].error, errors });
        }

        // Keep top-level id/hasGPS for single-file backwards compatibility + results array for batch
        res.json({
            id: results[0].id,
            filename: results[0].filename,
            thumb: results[0].thumb,
            hasGPS: results[0].hasGPS,
            uploadedCount: results.length,
            results,
            errors
        });
    });
});

router.post('/api/update-location', checkAuth, requireRole(['admin', 'engineer']), (req, res) => {
    const lat = parseFloat(req.body.lat);
    const lng = parseFloat(req.body.lng);
    if (isNaN(lat) || isNaN(lng)) return res.status(400).send("Invalid coordinates");

    db.run("UPDATE photos SET lat = ?, lng = ? WHERE id = ?", [lat, lng, req.body.id], () => {
        logActivity(req.session.username, "GPS_FIX", `Set GPS for photo ID: ${req.body.id}`);
        res.send("OK");
    });
});

router.get('/api/photos', checkAuth, (req, res) => {
    const { start, end, category, limit, offset } = req.query;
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

    const lim = parseInt(limit, 10);
    if (!isNaN(lim) && lim > 0) {
        sql += " LIMIT ?";
        params.push(lim);
        const off = parseInt(offset, 10);
        if (!isNaN(off) && off >= 0) {
            sql += " OFFSET ?";
            params.push(off);
        }
    }

    db.all(sql, params, (err, rows) => {
        if (err) return res.status(500).json([]);
        res.json(rows || []);
    });
});

router.post('/api/delete', checkAuth, requireRole(['admin', 'engineer']), (req, res) => {
    const photoId = parseInt(req.body.id, 10);
    if (isNaN(photoId)) return res.status(400).send("Invalid ID");

    db.get("SELECT path, thumb_path FROM photos WHERE id = ?", [photoId], (err, row) => {
        if (err || !row) return res.status(404).send("Record not found");

        const uploadsRoot = path.resolve(rootDir, 'uploads');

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

module.exports = router;
