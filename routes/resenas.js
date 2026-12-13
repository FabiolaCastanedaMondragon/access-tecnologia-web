const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { verificarToken, soloAdmin, registrarAuditoria } = require('../config/auth');

// 1. OBTENER RESEÑAS APROBADAS (Ruta pública para la página web)
router.get('/resenas', (req, res) => {
    db.query("SELECT id, nombre, comentario, estrellas, fecha_registro FROM resenas WHERE estado = 'aprobada' ORDER BY fecha_registro DESC", (err, results) => {
        if (err) return res.status(500).json({ error: 'Error al cargar las reseñas' });
        res.json(results);
    });
});

// 2. CREAR UNA NUEVA RESEÑA (Ruta pública)
router.post('/resenas', (req, res) => {
    const { nombre, comentario, estrellas } = req.body;

    if (!nombre || !comentario || !estrellas) {
        return res.status(400).json({ error: 'Faltan datos obligatorios' });
    }
    if (estrellas < 1 || estrellas > 5) {
        return res.status(400).json({ error: 'La calificación debe ser entre 1 y 5' });
    }

    // Se guarda por defecto en estado 'pendiente' para que el admin la apruebe
    db.query(
        'INSERT INTO resenas (nombre, comentario, estrellas, estado) VALUES (?, ?, ?, "pendiente")',
        [nombre.trim(), comentario.trim(), estrellas],
        (err, result) => {
            if (err) return res.status(500).json({ error: 'Error al guardar la reseña' });
            res.json({ success: true, id: result.insertId });
        }
    );
});

// ============================================================
// RUTAS EXCLUSIVAS PARA EL ADMINISTRADOR
// ============================================================

// 3. OBTENER TODAS LAS RESEÑAS (Para el panel de admin)
router.get('/resenas/admin', verificarToken, soloAdmin, (req, res) => {
    db.query('SELECT * FROM resenas ORDER BY fecha_registro DESC', (err, results) => {
        if (err) return res.status(500).json({ error: 'Error al cargar reseñas' });
        res.json(results);
    });
});

// 4. APROBAR O RECHAZAR RESEÑA
router.put('/resenas/:id', verificarToken, soloAdmin, (req, res) => {
    const { estado } = req.body; // 'aprobada' o 'rechazada'
    
    if (!['aprobada', 'rechazada'].includes(estado)) {
        return res.status(400).json({ error: 'Estado inválido' });
    }

    db.query('UPDATE resenas SET estado = ? WHERE id = ?', [estado, req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: 'Error al actualizar' });
        
        registrarAuditoria('resenas', req.params.id, 'actualizar', req.usuario.nombre, null, { estado });
        res.json({ success: true });
    });
});

// 5. ELIMINAR RESEÑA
router.delete('/resenas/:id', verificarToken, soloAdmin, (req, res) => {
    db.query('DELETE FROM resenas WHERE id = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json({ error: 'Error al eliminar' });
        
        registrarAuditoria('resenas', req.params.id, 'eliminar', req.usuario.nombre, null, null);
        res.json({ success: true });
    });
});

module.exports = router;