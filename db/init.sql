CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'user',
    mfa_secret VARCHAR(64),
    mfa_enabled BOOLEAN DEFAULT false,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS products (
    id SERIAL PRIMARY KEY,
    nombre VARCHAR(150) NOT NULL,
    descripcion TEXT,
    precio NUMERIC(12,2) NOT NULL,
    stock INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(50),
    action VARCHAR(100),
    ip VARCHAR(50),
    created_at TIMESTAMP DEFAULT NOW()
);

-- Usuario admin por defecto (password: Admin1234)
INSERT INTO users (username, password_hash, role) VALUES (
    'admin',
    '$2a$12$rmk7DzmW8hgXd7uJ1JV8PeqHl.z197ugOXpFk0Bf71zDfgR5bg8sy',
    'admin'
) ON CONFLICT (username) DO NOTHING;

-- Productos de prueba
INSERT INTO products (nombre, descripcion, precio, stock) VALUES
    ('Martillo carpintero 500g', 'Martillo de acero forjado', 8990, 50),
    ('Taladro percutor 750W', 'Taladro con percutor profesional', 49990, 15),
    ('Destornillador Phillips #2', 'Mango ergonómico antideslizante', 3490, 100),
    ('Cable eléctrico 2.5mm x10m', 'Cable THW calibre 12', 12500, 80),
    ('Pintura látex blanco 4L', 'Interior/exterior lavable', 11990, 30)
ON CONFLICT DO NOTHING;
