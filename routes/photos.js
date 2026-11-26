const express = require('express');
const multer = require('multer');
const ExifReader = require('exifreader');
const sharp = require('sharp');
const path = require('path');
const fs = require('fs');
const { db, logActivity } = require('../db/database');
const { checkAuth, requireRole } = require('../middleware/auth');

const router = express.Router();
const rootDir = path.join(__dirname, '..');

const upload = multer({
    dest: path.join(rootDir, 'temp'),
    limits: { fileSize: 150 * 1024 * 1024 }
});

router.post('/upload', checkAuth, upload.single('photo'), async (req, res) => {
    if (!req.file) return res.status(400).send("No file uploaded");

    const now = new Date();
    const monthFolder = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    const folderPath = path.join(rootDir, 'uploads', monthFolder);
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
        const finalPath = path.join(rootDir, 'uploads', dbPath);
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

            let processor = sharp(req.file.path).rotate();
            if (isPanoImage) {
                processor = processor.resize(8192, null, { withoutEnlargement: true });
            } else {
                processor = processor.resize(1600, 1600, { fit: 'inside', withoutEnlargement: true });
            }
            await processor.webp({ quality: 80 }).toFile(finalPath);

            const thumbFilename = `thumb_${stamp}-${safeBaseName}.webp`;
            dbThumbPath = `${monthFolder}/${thumbFilename}`;
            const finalThumbPath = path.join(rootDir, 'uploads', dbThumbPath);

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

router.post('/api/update-location', checkAuth, (req, res) => {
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
