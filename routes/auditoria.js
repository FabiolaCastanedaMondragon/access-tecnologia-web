const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { verificarToken, soloAdmin } = require('../config/auth');

router.get('/auditoria', verificarToken, soloAdmin, (req, res) => {
    db.query('SELECT * FROM auditoria ORDER BY id DESC LIMIT 200', (err, results) => {
        if (err) return res.status(500).json(err);
        res.json(results);
    });
});
module.exports = router;