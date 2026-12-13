const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const db = require('../config/db');
const { verificarToken, soloAdmin, registrarAuditoria, obtenerDiferencias } = require('../config/auth');

const SALT_ROUNDS = 10;

router.get('/usuarios', verificarToken, (req, res) => {
    const rol = req.usuario.rol;
    let query = 'SELECT id, nombre, email, rol, creado_en FROM usuarios ORDER BY id DESC';
    let params = [];

    if (rol === 'vendedor') { query = "SELECT id, nombre, email, rol, creado_en FROM usuarios WHERE rol = 'vendedor' ORDER BY id DESC"; }
    else if (rol === 'tecnico') { query = "SELECT id, nombre, email, rol, creado_en FROM usuarios WHERE rol = 'tecnico' ORDER BY id DESC"; }
    else if (rol !== 'admin') { query = 'SELECT id, nombre, email, rol, creado_en FROM usuarios WHERE id = ?'; params = [req.usuario.id]; }

    db.query(query, params, (err, results) => {
        if (err) return res.status(500).json(err);
        res.json(results);
    });
});

router.post('/usuarios', verificarToken, soloAdmin, async (req, res) => {
    const { nombre, email, password, rol } = req.body;
    if (!nombre || !email || !password || password.length < 6) return res.status(400).json({ error: 'Datos inválidos' });
    
    const rolFinal = ['admin', 'vendedor', 'tecnico'].includes(rol) ? rol : 'vendedor';
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    db.query('INSERT INTO usuarios (nombre, email, password, rol) VALUES (?, ?, ?, ?)', [nombre, email, hash, rolFinal], (err, result) => {
        if (err) return res.status(500).json(err);
        registrarAuditoria('usuarios', result.insertId, 'crear', req.usuario.nombre, null, { nombre, email, rol: rolFinal });
        res.json({ id: result.insertId });
    });
});

router.put('/usuarios/:id', verificarToken, async (req, res) => {
    const { id } = req.params;
    const { nombre, email, rol, password } = req.body;
    const soyAdmin = req.usuario.rol === 'admin';
    const esMiPerfil = String(id) === String(req.usuario.id);

    if (!soyAdmin && !esMiPerfil) return res.status(403).json({ error: 'Sin permiso' });
    if (!soyAdmin && rol !== undefined) return res.status(403).json({ error: 'Solo admin puede cambiar rol' });
    if (esMiPerfil && rol !== undefined) return res.status(403).json({ error: 'No puedes cambiar tu propio rol' });

    db.query('SELECT * FROM usuarios WHERE id = ?', [id], async (err, results) => {
        if (err || results.length === 0) return res.status(404).json({ error: 'No encontrado' });
        const anterior = results[0];
        const rolFinal = soyAdmin && !esMiPerfil ? (rol || anterior.rol) : anterior.rol;
        const cambioRol = rolFinal !== anterior.rol;
        const cambioPass = Boolean(password && password.trim() !== '');
        const incrementarVersion = cambioRol || cambioPass;

        let query, params;
        if (cambioPass) {
            const hash = await bcrypt.hash(password, SALT_ROUNDS);
            query = incrementarVersion ? 'UPDATE usuarios SET nombre=?, email=?, rol=?, password=?, token_version = token_version + 1 WHERE id=?' : 'UPDATE usuarios SET nombre=?, email=?, rol=?, password=? WHERE id=?';
            params = [nombre, email, rolFinal, hash, id];
        } else {
            query = incrementarVersion ? 'UPDATE usuarios SET nombre=?, email=?, rol=?, token_version = token_version + 1 WHERE id=?' : 'UPDATE usuarios SET nombre=?, email=?, rol=? WHERE id=?';
            params = [nombre, email, rolFinal, id];
        }

        const diff = obtenerDiferencias({ nombre: anterior.nombre, email: anterior.email, rol: anterior.rol }, { nombre, email, rol: rolFinal });
        db.query(query, params, (err3) => {
            if (err3) return res.status(500).json(err3);
            registrarAuditoria('usuarios', id, 'actualizar', req.usuario.nombre, diff.anteriores, diff.nuevos);
            res.json({ success: true });
        });
    });
});

router.delete('/usuarios/:id', verificarToken, soloAdmin, (req, res) => {
    if (String(req.params.id) === String(req.usuario.id)) return res.status(400).json({ error: 'No puedes eliminarte a ti mismo.' });
    db.query('DELETE FROM usuarios WHERE id = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json(err);
        registrarAuditoria('usuarios', req.params.id, 'eliminar', req.usuario.nombre, null, null);
        res.json({ success: true });
    });
});

module.exports = router;