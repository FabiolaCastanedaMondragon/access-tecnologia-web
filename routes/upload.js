const express = require('express');
const router = express.Router();
const upload = require('../config/multer');
const { verificarToken } = require('../config/auth');

router.post('/upload', verificarToken, upload.single('imagen'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No se recibió archivo' });
    res.json({ success: true, url: `/uploads/${req.file.filename}`, filename: req.file.filename });
});

module.exports = router;