const express = require('express');
const router = express.Router();
const db = require('../config/db');
const {
    verificarToken,
    registrarAuditoria,
    obtenerDiferencias
} = require('../config/auth');

// ==========================================
// ASIGNACIÓN AUTOMÁTICA DE COTIZACIONES
// ==========================================

function obtenerAsignacionEquilibrada(callback) {
    const sql = `
        SELECT u.id, COUNT(c.id) AS total_asignadas
        FROM usuarios u
        LEFT JOIN cotizaciones c ON c.id_usuario = u.id
        WHERE LOWER(u.rol) IN ('vendedor', 'admin')
        GROUP BY u.id
        ORDER BY total_asignadas ASC
    `;

    db.query(sql, (err, usuarios) => {
        if (err) return callback(err);
        if (!usuarios || usuarios.length === 0) {
            return callback(null, null);
        }

        const menorCarga = Number(usuarios[0].total_asignadas || 0);

        const empatados = usuarios.filter(
            usuario => Number(usuario.total_asignadas || 0) === menorCarga
        );

        const elegido = empatados[
            Math.floor(Math.random() * empatados.length)
        ];

        callback(null, elegido.id);
    });
}

// ==========================================
// GUARDAR NUEVA COTIZACIÓN
// ==========================================

router.post('/guardar_cotizacion', async (req, res) => {
    // 👇 LOG PARA SABER QUE LA PETICIÓN LLEGÓ 👇
    console.log('🚨 [Nueva Cotización] Petición recibida desde el sitio web');

    const {
        nombre_cliente,
        telefono,
        email_cliente,
        tipo_servicio,
        falla_detectada,
        ubicacion,
        urgencia,
        mensaje
    } = req.body;

    obtenerAsignacionEquilibrada((errorAsignacion, idUsuarioAsignado) => {
        if (errorAsignacion) {
            console.error('Error al seleccionar responsable:', errorAsignacion);
            return res.status(500).json({
                status: 'error',
                error: 'No fue posible asignar un responsable.'
            });
        }

        const query = `
            INSERT INTO cotizaciones
            (
                nombre_cliente,
                telefono,
                email_cliente,
                tipo_servicio,
                falla_detectada,
                ubicacion,
                urgencia,
                mensaje_adicional,
                id_usuario
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `;

        db.query(query, [
            nombre_cliente,
            telefono,
            email_cliente,
            tipo_servicio,
            falla_detectada,
            ubicacion,
            urgencia,
            mensaje,
            idUsuarioAsignado
        ], async (err, result) => {

            if (err) {
                console.error('❌ Error al guardar cotización en BD:', err);
                return res.status(500).json({ status: 'error' });
            }

            const idCotizacion = result.insertId;
            console.log(`✅ [Base de Datos] Cotización #${idCotizacion} guardada exitosamente.`);

            registrarAuditoria(
                'cotizaciones',
                idCotizacion,
                'crear',
                nombre_cliente || 'Cliente Web',
                null,
                {
                    tipo_servicio,
                    urgencia,
                    ubicacion,
                    id_usuario: idUsuarioAsignado
                }
            );

            // ==========================================
            // NOTIFICACIÓN DE WHATSAPP (CON DIAGNÓSTICO)
            // ==========================================
            try {
                const tokenMeta = process.env.WHATSAPP_TOKEN;
                const phoneNumberId = process.env.WHATSAPP_PHONE_ID;
                const destino = process.env.OPERATIVE_TEAM_PHONE;

                console.log('\n🔍 [WhatsApp] Iniciando envío de notificación...');
                console.log('   Token:', tokenMeta ? '✅ Configurado' : '❌ FALTA');
                console.log('   Phone ID:', phoneNumberId ? '✅ Configurado' : '❌ FALTA');
                console.log('   Teléfono Destino:', destino ? '✅ Configurado' : '❌ FALTA');

                if (tokenMeta && phoneNumberId && destino) {

                    const telefonoDestino = destino.startsWith('52')
                        ? destino
                        : '521' + destino;

                    const url =
                        `https://graph.facebook.com/v25.0/${phoneNumberId}/messages`;

                    const respuestaMeta = await fetch(url, {
                        method: 'POST',
                        headers: {
                            'Authorization': `Bearer ${tokenMeta}`,
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({
                            messaging_product: 'whatsapp',
                            to: telefonoDestino,
                            type: 'template',
                            template: {
                                name: 'resumen_cotizacion',
                                language: { code: 'es' },
                                components: [{
                                    type: 'body',
                                    parameters: [
                                        { type: 'text', text: String(idCotizacion) },
                                        { type: 'text', text: String(nombre_cliente || 'N/A') },
                                        { type: 'text', text: String(telefono || 'N/A') },
                                        { type: 'text', text: String(tipo_servicio || 'N/A') },
                                        { type: 'text', text: String(urgencia || 'Normal') },
                                        { type: 'text', text: String(ubicacion || 'No especificada') },
                                        { type: 'text', text: String(mensaje || 'Sin observaciones') }
                                    ]
                                }]
                            }
                        })
                    });

                    const datosRespuesta = await respuestaMeta.json();

                    if (!respuestaMeta.ok) {
                        console.error('❌ [WhatsApp] Meta RECHAZÓ el mensaje. Código:', respuestaMeta.status);
                        console.error('   Detalle del error:', JSON.stringify(datosRespuesta, null, 2));
                    } else {
                        console.log('✅ [WhatsApp] Mensaje enviado correctamente a Meta.');
                        console.log('   ID del mensaje:', datosRespuesta.messages?.[0]?.id);
                    }

                } else {
                    console.warn('⚠️ [WhatsApp] No se envió el mensaje porque faltan variables en el entorno de Railway.');
                }

            } catch (errorWhatsApp) {
                console.error('❌ [WhatsApp] Error de red o de código:', errorWhatsApp.message);
            }

            return res.json({
                status: 'success',
                id_cotizacion: idCotizacion,
                id_usuario: idUsuarioAsignado
            });
        });
    });
});

// ==========================================
// RASTREAR COTIZACIÓN
// ==========================================

router.get('/rastrear_cotizacion', (req, res) => {
    const { folio, email } = req.query;

    if (!folio || !email) {
        return res.status(400).json({
            error: 'Folio y correo son requeridos'
        });
    }

    db.query(
        `SELECT * FROM cotizaciones
         WHERE id = ? AND email_cliente = ?
         LIMIT 1`,
        [folio, email],
        (err, results) => {
            if (err) {
                return res.status(500).json({
                    error: 'Error del servidor'
                });
            }

            if (results.length === 0) {
                return res.status(404).json({
                    error: 'No se encontró la cotización'
                });
            }

            res.json(results[0]);
        }
    );
});

// ==========================================
// OBTENER COTIZACIONES
// ==========================================

router.get('/cotizaciones', verificarToken, (req, res) => {

    db.query(
        'SELECT * FROM cotizaciones ORDER BY id DESC',
        (err, results) => {
            if (err) return res.status(500).json(err);

            res.json(results);
        }
    );
});

// ==========================================
// ACTUALIZAR COTIZACIÓN
// ESTATUS, ASIGNACIÓN Y PRECIOS
// ==========================================

router.put('/cotizaciones/:id', verificarToken, (req, res) => {

    const {
        estatus,
        id_usuario
    } = req.body;

    const usuarioReal = req.usuario.nombre;

    const camposPrecio = [
        'costo_mano_obra',
        'costo_materiales',
        'total_cotizacion'
    ];

    const preciosEnviados = camposPrecio.some(campo =>
        Object.prototype.hasOwnProperty.call(req.body, campo)
    );

    const estatusPermitidos = [
        'pendiente',
        'contactado',
        'enviada',
        'cerrada',
        'rechazada'
    ];

    // Validar que existan cambios
    if (
        estatus === undefined &&
        id_usuario === undefined &&
        !preciosEnviados
    ) {
        return res.status(400).json({
            error: 'No se recibieron cambios.'
        });
    }

    // Validar estatus
    if (
        estatus !== undefined &&
        !estatusPermitidos.includes(estatus)
    ) {
        return res.status(400).json({
            error: 'El estatus seleccionado no es válido.'
        });
    }

    // Solo administradores pueden reasignar
    if (
        id_usuario !== undefined &&
        String(
            req.usuario.rol || req.usuario.role || ''
        ).toLowerCase() !== 'admin'
    ) {
        return res.status(403).json({
            error: 'Solo un administrador puede reasignar cotizaciones.'
        });
    }

    // Validar precios
    for (const campo of camposPrecio) {

        if (
            Object.prototype.hasOwnProperty.call(req.body, campo)
        ) {
            const valor = req.body[campo];

            if (
                valor !== null &&
                (
                    valor === '' ||
                    !Number.isFinite(Number(valor)) ||
                    Number(valor) < 0 ||
                    Number(valor) > 99999999.99
                )
            ) {
                return res.status(400).json({
                    error: `El importe de ${campo} no es válido.`
                });
            }
        }
    }

    // Consultar cotización actual
    db.query(
        'SELECT * FROM cotizaciones WHERE id = ?',
        [req.params.id],
        (err, results) => {

            if (err) {
                return res.status(500).json({
                    error: 'Error al consultar la cotización.'
                });
            }

            if (!results || results.length === 0) {
                return res.status(404).json({
                    error: 'Cotización no encontrada.'
                });
            }

            const anterior = results[0];

            const actualizar = nuevoUsuario => {

                const nuevoEstatus =
                    estatus !== undefined
                        ? estatus
                        : (anterior.estatus || 'pendiente');

                const nuevosValores = {
                    estatus: nuevoEstatus,
                    id_usuario: nuevoUsuario,

                    costo_mano_obra:
                        Object.prototype.hasOwnProperty.call(
                            req.body,
                            'costo_mano_obra'
                        )
                            ? req.body.costo_mano_obra
                            : anterior.costo_mano_obra,

                    costo_materiales:
                        Object.prototype.hasOwnProperty.call(
                            req.body,
                            'costo_materiales'
                        )
                            ? req.body.costo_materiales
                            : anterior.costo_materiales,

                    total_cotizacion:
                        Object.prototype.hasOwnProperty.call(
                            req.body,
                            'total_cotizacion'
                        )
                            ? req.body.total_cotizacion
                            : anterior.total_cotizacion
                };

                // Calcular total automáticamente
                if (preciosEnviados) {

                    const mano = nuevosValores.costo_mano_obra;
                    const materiales = nuevosValores.costo_materiales;

                    if (
                        mano !== null &&
                        mano !== undefined &&
                        materiales !== null &&
                        materiales !== undefined
                    ) {

                        const totalCalculado = Number(
                            (
                                Number(mano) +
                                Number(materiales)
                            ).toFixed(2)
                        );

                        if (
                            nuevosValores.total_cotizacion !== null &&
                            nuevosValores.total_cotizacion !== undefined &&
                            Math.abs(
                                Number(nuevosValores.total_cotizacion) -
                                totalCalculado
                            ) > 0.01
                        ) {
                            return res.status(400).json({
                                error: 'El total no coincide con la suma de mano de obra y materiales.'
                            });
                        }

                        nuevosValores.total_cotizacion = totalCalculado;

                    } else {
                        nuevosValores.total_cotizacion = null;
                    }
                }

                const anteriores = {
                    estatus: anterior.estatus,
                    id_usuario: anterior.id_usuario,
                    costo_mano_obra: anterior.costo_mano_obra,
                    costo_materiales: anterior.costo_materiales,
                    total_cotizacion: anterior.total_cotizacion
                };

                const diff = obtenerDiferencias(
                    anteriores,
                    nuevosValores
                );

                const sql = `
                    UPDATE cotizaciones
                    SET
                        estatus = ?,
                        id_usuario = ?,
                        costo_mano_obra = ?,
                        costo_materiales = ?,
                        total_cotizacion = ?
                    WHERE id = ?
                `;

                db.query(sql, [
                    nuevosValores.estatus,
                    nuevosValores.id_usuario,
                    nuevosValores.costo_mano_obra ?? null,
                    nuevosValores.costo_materiales ?? null,
                    nuevosValores.total_cotizacion ?? null,
                    req.params.id
                ], err2 => {

                    if (err2) {
                        console.error(
                            'Error al actualizar cotización:',
                            err2
                        );

                        return res.status(500).json({
                            error: 'No se pudo actualizar la cotización.'
                        });
                    }

                    registrarAuditoria(
                        'cotizaciones',
                        req.params.id,
                        'actualizar',
                        usuarioReal,
                        diff.anteriores,
                        diff.nuevos
                    );

                    return res.json({
                        success: true,
                        id_usuario: nuevoUsuario,
                        estatus: nuevosValores.estatus,
                        costo_mano_obra: nuevosValores.costo_mano_obra,
                        costo_materiales: nuevosValores.costo_materiales,
                        total_cotizacion: nuevosValores.total_cotizacion
                    });
                });
            };

            // Mantener asignación actual si no se envía otra
            if (id_usuario === undefined) {
                return actualizar(anterior.id_usuario ?? null);
            }

            if (id_usuario === null || id_usuario === '') {
                return actualizar(null);
            }

            // Validar nuevo responsable
            db.query(
                `SELECT id FROM usuarios
                 WHERE id = ?
                 AND LOWER(rol) IN ('vendedor', 'admin')
                 LIMIT 1`,
                [id_usuario],
                (errUsuario, usuarios) => {

                    if (errUsuario) {
                        return res.status(500).json({
                            error: 'Error al validar al responsable.'
                        });
                    }

                    if (!usuarios || usuarios.length === 0) {
                        return res.status(400).json({
                            error: 'El usuario seleccionado no existe o no tiene rol VENDEDOR o ADMIN.'
                        });
                    }

                    return actualizar(usuarios[0].id);
                }
            );
        }
    );
});

module.exports = router;