const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { verificarToken, adminOVendedor, registrarAuditoria, obtenerDiferencias } = require('../config/auth');

router.get('/productos', (req, res) => {
    db.query('SELECT * FROM productos ORDER BY id DESC', (err, results) => {
        if (err) return res.status(500).json(err);
        res.json(results);
    });
});

router.post('/productos', verificarToken, adminOVendedor, (req, res) => {
    const { nombre_producto, descripcion, precio, stock, imagen } = req.body;
    db.query('INSERT INTO productos (nombre_producto, descripcion, precio, stock, imagen) VALUES (?, ?, ?, ?, ?)',
        [nombre_producto, descripcion, precio, stock, imagen], (err, result) => {
            if (err) return res.status(500).json(err);
            registrarAuditoria('productos', result.insertId, 'crear', req.usuario.nombre, null, { nombre_producto, precio, stock });
            res.json({ success: true, id: result.insertId });
        });
});

router.put('/productos/:id', verificarToken, adminOVendedor, (req, res) => {
    const { nombre_producto, descripcion, precio, stock, imagen } = req.body;
    db.query('SELECT * FROM productos WHERE id = ?', [req.params.id], (err, results) => {
        if (err || results.length === 0) return res.status(404).json({ error: 'No encontrado' });
        const diff = obtenerDiferencias(results[0], { nombre_producto, descripcion, precio, stock, imagen });
        db.query('UPDATE productos SET nombre_producto=?, descripcion=?, precio=?, stock=?, imagen=? WHERE id=?',
            [nombre_producto, descripcion, precio, stock, imagen, req.params.id], (err2) => {
                if (err2) return res.status(500).json(err2);
                registrarAuditoria('productos', req.params.id, 'actualizar', req.usuario.nombre, diff.anteriores, diff.nuevos);
                res.json({ success: true });
            });
    });
});

router.delete('/productos/:id', verificarToken, adminOVendedor, (req, res) => {
    db.query('DELETE FROM productos WHERE id = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json(err);
        registrarAuditoria('productos', req.params.id, 'eliminar', req.usuario.nombre, null, null);
        res.json({ success: true });
    });
});

module.exports = router;