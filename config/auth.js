// config/auth.js
const jwt = require('jsonwebtoken');
const db = require('./db');
require('dotenv').config();

const JWT_SECRET = process.env.JWT_SECRET;

function verificarToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: 'No autenticado. Inicia sesión.' });

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) return res.status(401).json({ error: 'Token inválido o expirado.' });

        db.query('SELECT id, nombre, email, rol, token_version FROM usuarios WHERE id = ? LIMIT 1', [decoded.id], (dbErr, results) => {
            if (dbErr) return res.status(500).json({ error: 'Error del servidor' });
            if (results.length === 0) return res.status(401).json({ error: 'Usuario no encontrado.' });

            const usuarioBD = results[0];
            if ((decoded.token_version ?? 1) !== (usuarioBD.token_version ?? 1)) {
                return res.status(401).json({ code: 'SESSION_INVALIDATED', error: 'Tu rol o cuenta fue modificada. Inicia sesión nuevamente.' });
            }

            req.usuario = { id: usuarioBD.id, email: usuarioBD.email, rol: usuarioBD.rol || 'vendedor', nombre: usuarioBD.nombre };
            next();
        });
    });
}

function soloAdmin(req, res, next) {
    if (!req.usuario || req.usuario.rol !== 'admin') return res.status(403).json({ error: 'Solo administradores' });
    next();
}

function adminOVendedor(req, res, next) {
    if (!req.usuario || !['admin', 'vendedor'].includes(req.usuario.rol)) return res.status(403).json({ error: 'Solo administradores o vendedores' });
    next();
}

function registrarAuditoria(tabla, registro_id, accion, usuario, datos_anteriores = null, datos_nuevos = null) {
    const query = `INSERT INTO auditoria (tabla, registro_id, accion, usuario, datos_anteriores, datos_nuevos, fecha) VALUES (?, ?, ?, ?, ?, ?, NOW())`;
    db.query(query, [tabla || 'sistema', registro_id || 0, accion, usuario || 'Sistema', datos_anteriores ? JSON.stringify(datos_anteriores) : null, datos_nuevos ? JSON.stringify(datos_nuevos) : null], (err) => {
        if (err) console.error('❌ Error auditoría:', err);
    });
}

function obtenerDiferencias(anterior, nuevo) {
    const cambiosAnteriores = {};
    const cambiosNuevos = {};
    for (const key in nuevo) {
        if (nuevo[key] !== undefined && String(anterior[key]) !== String(nuevo[key])) {
            cambiosAnteriores[key] = anterior[key];
            cambiosNuevos[key] = nuevo[key];
        }
    }
    return { anteriores: Object.keys(cambiosAnteriores).length > 0 ? cambiosAnteriores : null, nuevos: Object.keys(cambiosNuevos).length > 0 ? cambiosNuevos : null };
}

module.exports = { verificarToken, soloAdmin, adminOVendedor, registrarAuditoria, obtenerDiferencias };