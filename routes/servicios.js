const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { verificarToken, adminOVendedor, registrarAuditoria, obtenerDiferencias } = require('../config/auth');

router.get('/servicios', (req, res) => {
    db.query('SELECT * FROM servicios ORDER BY id_servicio DESC', (err, results) => {
        if (err) return res.status(500).json(err);
        res.json(results);
    });
});

router.get('/servicios/:id', (req, res) => {
    db.query('SELECT * FROM servicios WHERE id_servicio = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json(err);
        if (results.length === 0) return res.status(404).json({ error: 'Servicio no encontrado' });
        res.json(results[0]);
    });
});

router.post('/servicios', verificarToken, adminOVendedor, (req, res) => {
    const { nombre_servicio, precio_base, imagen_url, descripcion, detalle, estado, categoria_id } = req.body;
    if (!nombre_servicio || isNaN(precio_base) || precio_base < 0) return res.status(400).json({ error: 'Datos inválidos' });
    
    db.query('INSERT INTO servicios (nombre_servicio, precio_base, imagen_url, descripcion, detalle, estado, categoria_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
        [nombre_servicio, precio_base, imagen_url, descripcion, detalle || null, estado, categoria_id || 1], (err, result) => {
            if (err) return res.status(500).json(err);
            registrarAuditoria('servicios', result.insertId, 'crear', req.usuario.nombre, null, { nombre_servicio, precio_base });
            res.json({ id_servicio: result.insertId });
        });
});

router.put('/servicios/:id', verificarToken, adminOVendedor, (req, res) => {
    const { nombre_servicio, precio_base, imagen_url, descripcion, detalle, estado, categoria_id } = req.body;
    db.query('SELECT * FROM servicios WHERE id_servicio = ?', [req.params.id], (err, results) => {
        if (err || results.length === 0) return res.status(404).json({ error: 'No encontrado' });
        const diff = obtenerDiferencias(results[0], { nombre_servicio, precio_base, imagen_url, descripcion, detalle, estado, categoria_id });
        db.query('UPDATE servicios SET nombre_servicio=?, precio_base=?, imagen_url=?, descripcion=?, detalle=?, estado=?, categoria_id=? WHERE id_servicio=?',
            [nombre_servicio, precio_base, imagen_url, descripcion, detalle || null, estado, categoria_id || 1, req.params.id], (err2) => {
                if (err2) return res.status(500).json(err2);
                registrarAuditoria('servicios', req.params.id, 'actualizar', req.usuario.nombre, diff.anteriores, diff.nuevos);
                res.json({ success: true });
            });
    });
});

router.delete('/servicios/:id', verificarToken, adminOVendedor, (req, res) => {
    db.query('DELETE FROM servicios WHERE id_servicio = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json(err);
        registrarAuditoria('servicios', req.params.id, 'eliminar', req.usuario.nombre, null, null);
        res.json({ success: true });
    });
});

module.exports = router;