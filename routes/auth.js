const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { OAuth2Client } = require('google-auth-library');
const db = require('../config/db');
const { registrarAuditoria } = require('../config/auth');
require('dotenv').config();

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES = '7d';
const SALT_ROUNDS = 10;
const client = new OAuth2Client('62107681583-ebfckf4iuq0ocbgont2mg4votqp0k97i.apps.googleusercontent.com');

const loginLimiter = rateLimit({
    windowMs: 5 * 60 * 1000, max: 3,
    message: { success: false, error: 'Demasiados intentos fallidos. Bloqueado por 5 minutos.' },
    standardHeaders: true, legacyHeaders: false, skipSuccessfulRequests: true
});

const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, max: 3,
    message: { success: false, error: 'Demasiados registros. Intenta más tarde.' }
});

// LOGIN
router.post('/login', loginLimiter, (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ success: false, error: 'Email y contraseña requeridos' });

    db.query('SELECT * FROM usuarios WHERE email = ?', [email], async (err, results) => {
        if (err) return res.status(500).json({ success: false, error: 'Error del servidor' });
        if (results.length === 0) {
            registrarAuditoria('usuarios', 0, 'crear', 'Sistema', null, { evento: 'LOGIN_FALLIDO', email, razon: 'Usuario no existe' });
            return res.status(401).json({ success: false, error: 'Correo o contraseña incorrectos' });
        }

        const u = results[0];
        const hashAlmacenado = u.password_hash || u.password;
        let passwordOk = false;
        try { passwordOk = await bcrypt.compare(password, hashAlmacenado); } catch (e) { passwordOk = false; }

        if (!passwordOk) {
            registrarAuditoria('usuarios', u.id, 'crear', u.nombre, null, { evento: 'LOGIN_FALLIDO', email, razon: 'Contraseña incorrecta' });
            return res.status(401).json({ success: false, error: 'Correo o contraseña incorrectos' });
        }

        const token = jwt.sign({ id: u.id, email: u.email, rol: u.rol || 'vendedor', nombre: u.nombre, token_version: u.token_version ?? 1 }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
        registrarAuditoria('usuarios', u.id, 'crear', u.nombre, null, { evento: 'LOGIN_OK', email });
        res.json({ success: true, token, id: u.id, usuario: u.nombre, email: u.email, rol: u.rol || 'vendedor' });
    });
});

// GOOGLE LOGIN
router.post('/auth/google', async (req, res) => {
    const { credential } = req.body;
    try {
        const ticket = await client.verifyIdToken({ idToken: credential, audience: '62107681583-ebfckf4iuq0ocbgont2mg4votqp0k97i.apps.googleusercontent.com' });
        const { email, name: nombre } = ticket.getPayload();

        db.query('SELECT * FROM usuarios WHERE email = ?', [email], (err, results) => {
            if (err) return res.status(500).json({ success: false, error: 'Error en la BD' });

            const finalizar = (u) => {
                const token = jwt.sign({ id: u.id, email: u.email, rol: u.rol || 'vendedor', nombre: u.nombre, token_version: u.token_version ?? 1 }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
                res.json({ success: true, token, id: u.id, usuario: u.nombre, email: u.email, rol: u.rol || 'vendedor' });
            };

            if (results.length > 0) {
                registrarAuditoria('usuarios', results[0].id, 'crear', nombre, null, { evento: 'LOGIN_GOOGLE', email });
                return finalizar(results[0]);
            }
            return res.status(401).json({ success: false, error: 'Tu correo no está autorizado. Pide al administrador que registre tu cuenta.' });
        });
    } catch (error) {
        res.status(401).json({ success: false, error: 'Token de Google inválido' });
    }
});

// REGISTER DESHABILITADO
router.post('/register', registerLimiter, (req, res) => {
    res.status(403).json({ success: false, error: 'El registro público está deshabilitado. Solicita tu cuenta al administrador.' });
});

module.exports = router;