const express = require('express');
const cors = require('cors');
const path = require('path');
const helmet = require('helmet');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const db = require('./config/db'); // Importamos la conexión para que se ejecute
require('dotenv').config();

const app = express();
app.set('trust proxy', 1);

// Configuración básica
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false, crossOriginOpenerPolicy: false, crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(compression());
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Rate Limiting Global
const globalLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 600, message: { error: 'Demasiadas peticiones.' } });
app.use('/api/', globalLimiter);

// Crear tabla CRM automáticamente al iniciar
db.query(`
    CREATE TABLE IF NOT EXISTS crm_seguimientos (
        id INT AUTO_INCREMENT PRIMARY KEY, cliente_clave VARCHAR(255) NOT NULL,
        cotizacion_id INT NULL, nombre_cliente VARCHAR(180) NOT NULL,
        email_cliente VARCHAR(180) NULL, telefono VARCHAR(40) NULL,
        estado ENUM('pendiente','contactado','interesado','aceptado','rechazado') NOT NULL DEFAULT 'pendiente',
        nota TEXT NOT NULL, fecha_proximo_contacto DATE NULL,
        creado_por VARCHAR(120) NOT NULL, creado_en TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_crm_cliente (cliente_clave), INDEX idx_crm_fecha (fecha_proximo_contacto)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
`, (err) => { if (!err) console.log('✅ Tabla CRM lista'); });
// Crear tabla de Reseñas automáticamente al iniciar
db.query(`
    CREATE TABLE IF NOT EXISTS resenas (
        id INT AUTO_INCREMENT PRIMARY KEY,
        nombre VARCHAR(100) NOT NULL,
        comentario TEXT NOT NULL,
        estrellas INT NOT NULL,
        estado ENUM('pendiente', 'aprobada', 'rechazada') DEFAULT 'pendiente',
        fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
`, (err) => {
    if (err) console.error('❌ No se pudo preparar la tabla resenas:', err.message);
    else console.log('✅ Tabla de Reseñas lista');
});

// ============================================================
// === RUTAS DE LA API ===
// ============================================================
app.use('/api', require('./routes/auth'));           // Login, Google, Register
app.use('/api', require('./routes/cotizaciones'));   // Guardar, rastrear, obtener, actualizar
app.use('/api', require('./routes/crm'));            // Seguimientos CRM
app.use('/api', require('./routes/servicios'));      // CRUD Servicios
app.use('/api', require('./routes/productos'));      // CRUD Productos
app.use('/api', require('./routes/usuarios'));       // CRUD Usuarios
app.use('/api', require('./routes/auditoria'));      // Auditoría
app.use('/api', require('./routes/configuracion'));  // Configuración
app.use('/api', require('./routes/upload'));         // Subida de imágenes
app.use('/api', require('./routes/resenas'));        // Reseñas

// ============================================================
// === RUTAS DE PÁGINAS (URLs LIMPIAS Y PROFESIONALES) ===
// ============================================================
// Sitio Público
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'views', 'public', 'index.html')));
app.get('/catalogo', (req, res) => res.sendFile(path.join(__dirname, 'views', 'public', 'catalogo.html')));
app.get('/cotizadora', (req, res) => res.sendFile(path.join(__dirname, 'views', 'public', 'cotizadora.html')));
app.get('/servicio', (req, res) => res.sendFile(path.join(__dirname, 'views', 'public', 'servicio.html')));
app.get('/privacidad', (req, res) => res.sendFile(path.join(__dirname, 'views', 'public', 'privacidad.html')));
app.get('/terminos', (req, res) => res.sendFile(path.join(__dirname, 'views', 'public', 'terminos.html')));

// Panel Administrativo
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'views', 'admin', 'login.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'views', 'admin', 'admin.html')));

// ============================================================
// === REDIRECCIONES (Para que no marque error si ponen .html) ===
// ============================================================
// Si alguien busca las rutas viejas con .html, lo redirigimos a la URL limpia
app.get('/index.html', (req, res) => res.redirect(301, '/'));
app.get('/catalogo.html', (req, res) => res.redirect(301, '/catalogo'));
app.get('/cotizadora.html', (req, res) => res.redirect(301, '/cotizadora'));
app.get('/servicio.html', (req, res) => res.redirect(301, '/servicio'));
app.get('/privacidad.html', (req, res) => res.redirect(301, '/privacidad'));
app.get('/terminos.html', (req, res) => res.redirect(301, '/terminos'));
app.get('/login.html', (req, res) => res.redirect(301, '/login'));
app.get('/admin.html', (req, res) => res.redirect(301, '/admin'));
app.get('/register.html', (req, res) => res.redirect(301, '/login'));
app.get('/register', (req, res) => res.redirect(301, '/login'));

// Manejo de errores
app.use((err, req, res, next) => {
    console.error('❌ Error:', err.message);
    res.status(500).json({ error: 'Error interno del servidor' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`🚀 Servidor seguro en puerto ${PORT}`);
    console.log(`🔒 JWT + bcrypt + rate limiting activados`);
    console.log(`📁 Arquitectura modular (Routes) implementada`);
    console.log(`🔗 URLs Limpias Activadas (Clean URLs)`);
});