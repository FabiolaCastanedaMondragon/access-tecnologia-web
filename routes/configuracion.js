const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { verificarToken, soloAdmin, registrarAuditoria } = require('../config/auth');

router.get('/configuracion', (req, res) => {
    db.query('SELECT clave, valor FROM configuracion', (err, results) => {
        if (err) return res.status(500).json({ error: 'No se pudo cargar la configuración' });
        const config = {};
        for (const fila of results) config[fila.clave] = fila.valor;
        res.json(config);
    });
});

router.post('/configuracion', verificarToken, soloAdmin, (req, res) => {
    const datos = req.body;
    if (!datos || typeof datos !== 'object' || Array.isArray(datos)) return res.status(400).json({ error: 'Datos inválidos' });
    const entradas = Object.entries(datos).filter(([, valor]) => valor !== undefined);
    if (entradas.length === 0) return res.status(400).json({ error: 'No hay campos' });

    const placeholders = entradas.map(() => '(?, ?)').join(', ');
    const params = entradas.flatMap(([clave, valor]) => [ String(clave).slice(0, 100), valor === null ? null : String(valor) ]);
    
    db.query(`INSERT INTO configuracion (clave, valor) VALUES ${placeholders} ON DUPLICATE KEY UPDATE valor = VALUES(valor)`, params, (err) => {
        if (err) return res.status(500).json({ error: 'No se pudo guardar' });
        registrarAuditoria('configuracion', 1, 'actualizar', req.usuario.nombre, null, datos);
        res.json({ success: true });
    });
});
module.exports = router;