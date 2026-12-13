const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { verificarToken, adminOVendedor, registrarAuditoria } = require('../config/auth');

router.get('/crm/seguimientos', verificarToken, adminOVendedor, (req, res) => {
    db.query('SELECT * FROM crm_seguimientos ORDER BY creado_en DESC, id DESC', (err, results) => {
        if (err) return res.status(500).json({ error: 'No se pudieron consultar los seguimientos.' });
        res.json(results);
    });
});

router.post('/crm/seguimientos', verificarToken, adminOVendedor, (req, res) => {
    const { cliente_clave, cotizacion_id, nombre_cliente, email_cliente, telefono, estado, nota, fecha_proximo_contacto } = req.body;
    const estadosPermitidos = ['pendiente', 'contactado', 'interesado', 'aceptado', 'rechazado'];
    
    if (!cliente_clave || !nombre_cliente || !nota || !estado) return res.status(400).json({ error: 'Cliente, estado y nota son obligatorios.' });
    if (!estadosPermitidos.includes(estado)) return res.status(400).json({ error: 'El estado no es válido.' });

    const query = `INSERT INTO crm_seguimientos (cliente_clave, cotizacion_id, nombre_cliente, email_cliente, telefono, estado, nota, fecha_proximo_contacto, creado_por) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`;
    const params = [ String(cliente_clave).slice(0, 255), cotizacion_id || null, String(nombre_cliente).trim().slice(0, 180), email_cliente || null, telefono || null, estado, String(nota).trim(), fecha_proximo_contacto || null, req.usuario.nombre || 'Usuario' ];

    db.query(query, params, (err, result) => {
        if (err) return res.status(500).json({ error: 'No se pudo guardar el seguimiento.' });
        registrarAuditoria('crm_seguimientos', result.insertId, 'crear', req.usuario.nombre, null, { cliente: params[2], estado });
        res.status(201).json({ success: true, id: result.insertId });
    });
});

module.exports = router;