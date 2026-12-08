-- ============================================================================
-- COMPONENTE DE CERTIFICACIÓN ELECTRÓNICA SEP (ESTÁNDAR DEC v3.0)
-- Script DDL v1.0 (Flyway: V1__init_componente_sep_dec_v3.sql)
-- Motor objetivo: PostgreSQL 16+ | Segregación TB-05 (Esquemas D1, D2 y D3)
-- Autor: Pablo Arnaud Cruz | Proyecto Recepcional LISTI - UV
-- Alineación: OWASP ASVS v4.0.3 (V4.3, V5.3, V6.1, V7.2, V11.1) & BR-03/07/08
-- ============================================================================

-- Extensiones requeridas para UUID v4 (RFC 4122) y cifrado AES-256 en reposo
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Creación de esquemas segregados por dominio de datos y sensibilidad
CREATE SCHEMA IF NOT EXISTS d1_padron;
CREATE SCHEMA IF NOT EXISTS d2_acervo;
CREATE SCHEMA IF NOT EXISTS d3_auditoria;

-- ============================================================================
-- ESQUEMA D1: PADRÓN DE IPES, CERTIFICADOS .CER, RVOES Y CATÁLOGOS SEP
-- ============================================================================

CREATE TABLE d1_padron.ipes_institucion (
    id_entidad              VARCHAR(20)  PRIMARY KEY,
    id_nombre_institucion   VARCHAR(20)  NOT NULL UNIQUE,
    nombre_institucion      VARCHAR(255) NOT NULL,
    id_campus               VARCHAR(20)  NOT NULL,
    campus_nombre           VARCHAR(180) NOT NULL,
    id_entidad_federativa   VARCHAR(10)  NOT NULL,
    client_cert_thumbprint  CHAR(64)     NOT NULL, -- Huella SHA-256 de canal mTLS/JWT (BR-03)
    estatus                 VARCHAR(20)  NOT NULL DEFAULT 'ACTIVA'
                            CHECK (estatus IN ('ACTIVA', 'SUSPENDIDA', 'BAJA')),
    creado_en               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    actualizado_en          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE d1_padron.ipes_certificado_cer (
    no_certificado          CHAR(20)     PRIMARY KEY CHECK (no_certificado ~ '^[0-9]{20}$'),
    id_entidad              VARCHAR(20)  NOT NULL REFERENCES d1_padron.ipes_institucion(id_entidad),
    curp_responsable        CHAR(18)     NOT NULL CHECK (LENGTH(curp_responsable) = 18),
    nombre_responsable      VARCHAR(120) NOT NULL,
    primer_apellido         VARCHAR(100) NOT NULL,
    segundo_apellido        VARCHAR(100),
    id_cargo                VARCHAR(10)  NOT NULL,
    certificado_base64      TEXT         NOT NULL,
    vigente_desde           TIMESTAMPTZ  NOT NULL,
    vigente_hasta           TIMESTAMPTZ  NOT NULL,
    estatus                 VARCHAR(20)  NOT NULL DEFAULT 'ACTIVO'
                            CHECK (estatus IN ('ACTIVO', 'REVOCADO', 'EXPIRADO')),
    registrado_en           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_cer_vigencia CHECK (vigente_hasta > vigente_desde)
);

CREATE TABLE d1_padron.ipes_rvoe (
    id_rvoe                 BIGSERIAL    PRIMARY KEY,
    id_entidad              VARCHAR(20)  NOT NULL REFERENCES d1_padron.ipes_institucion(id_entidad),
    numero_rvoe             VARCHAR(50)  NOT NULL,
    fecha_expedicion        TIMESTAMPTZ  NOT NULL,
    id_carrera              VARCHAR(20)  NOT NULL,
    nombre_carrera          VARCHAR(255) NOT NULL,
    id_nivel_estudios       VARCHAR(10)  NOT NULL,
    id_tipo_periodo         VARCHAR(10)  NOT NULL,
    calificacion_minima     NUMERIC(4,2) NOT NULL DEFAULT 5.00,
    calificacion_maxima     NUMERIC(4,2) NOT NULL DEFAULT 10.00,
    calificacion_aprobatoria NUMERIC(4,2) NOT NULL DEFAULT 6.00,
    estatus                 VARCHAR(20)  NOT NULL DEFAULT 'VIGENTE'
                            CHECK (estatus IN ('VIGENTE', 'CANCELADO', 'SUSPENDIDO')),
    CONSTRAINT uq_ipes_numero_rvoe UNIQUE (id_entidad, numero_rvoe)
);

CREATE TABLE d1_padron.catalogo_sep (
    id_catalogo             BIGSERIAL    PRIMARY KEY,
    tipo_catalogo           VARCHAR(40)  NOT NULL, -- ENTIDAD_FED, CARGO, TIPO_CERT, TIPO_ASIG, etc.
    clave_sep               VARCHAR(20)  NOT NULL,
    descripcion             VARCHAR(255) NOT NULL,
    version_norma           VARCHAR(10)  NOT NULL DEFAULT '3.0',
    activo                  BOOLEAN      NOT NULL DEFAULT TRUE,
    actualizado_en          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_catalogo_tipo_clave UNIQUE (tipo_catalogo, clave_sep)
);

-- Índices de consulta rápida en validación de frontera (Capa 2 y Capa 4)
CREATE INDEX idx_cer_entidad_estatus ON d1_padron.ipes_certificado_cer(id_entidad, estatus);
CREATE INDEX idx_rvoe_entidad_numero ON d1_padron.ipes_rvoe(id_entidad, numero_rvoe);
CREATE INDEX idx_cat_sep_tipo_activo ON d1_padron.catalogo_sep(tipo_catalogo, activo);

-- ============================================================================
-- ESQUEMA D2: TRANSACCIONES FEA (BR-07), ACERVO DEC TIMBRADOS (AES-256) Y SIGED
-- ============================================================================

CREATE TABLE d2_acervo.transaccion_fea (
    folio_transaccion_fea   VARCHAR(50)  PRIMARY KEY,
    id_entidad              VARCHAR(20)  NOT NULL REFERENCES d1_padron.ipes_institucion(id_entidad),
    idempotency_key         UUID         NOT NULL,
    folio_control           VARCHAR(40)  NOT NULL,
    sha256_xml              CHAR(64)     NOT NULL CHECK (sha256_xml ~ '^[0-9a-f]{64}$'),
    no_certificado          CHAR(20)     NOT NULL REFERENCES d1_padron.ipes_certificado_cer(no_certificado),
    acuse_recepcion         VARCHAR(50)  NOT NULL,
    estado                  VARCHAR(20)  NOT NULL DEFAULT 'AUTENTICADO'
                            CHECK (estado IN ('AUTENTICADO', 'TIMBRADO', 'EXPIRADO', 'RECHAZADO')),
    expira_en               TIMESTAMPTZ  NOT NULL,
    creado_en               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    actualizado_en          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- Garantiza idempotencia en Fase 1 por institución (BR-08)
    CONSTRAINT uq_fea_entidad_idempotency UNIQUE (id_entidad, idempotency_key)
);

CREATE TABLE d2_acervo.certificado_dec (
    folio_digital           UUID         PRIMARY KEY DEFAULT gen_random_uuid(), -- RFC 4122 CSPRNG
    folio_transaccion_fea   VARCHAR(50)  NOT NULL UNIQUE REFERENCES d2_acervo.transaccion_fea(folio_transaccion_fea),
    id_entidad              VARCHAR(20)  NOT NULL REFERENCES d1_padron.ipes_institucion(id_entidad),
    idempotency_key         UUID         NOT NULL,
    folio_control           VARCHAR(40)  NOT NULL,
    -- Datos personales y XML timbrado cifrados en reposo con AES-256 (ASVS V6.1)
    curp_alumno_hash        CHAR(64)     NOT NULL, -- SHA-256 para búsqueda sin exponer CURP en claro
    curp_alumno_enc         BYTEA        NOT NULL, -- AES-256-GCM gestionado por capa criptográfica
    xml_timbrado_enc        BYTEA        NOT NULL, -- XML completo (DEC + Dreoe + SepIpes) cifrado AES-256
    sha256_xml_timbrado     CHAR(64)     NOT NULL CHECK (sha256_xml_timbrado ~ '^[0-9a-f]{64}$'),
    sello_dreoe_hash        CHAR(64)     NOT NULL,
    fecha_sep_ipes          TIMESTAMPTZ  NOT NULL, -- Timestamp oficial TSA (RFC 3161)
    url_validacion_siged    VARCHAR(255) NOT NULL,
    creado_en               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- Prevención estricta de doble timbrado (BR-08)
    CONSTRAINT uq_dec_entidad_idempotency UNIQUE (id_entidad, idempotency_key),
    CONSTRAINT uq_dec_entidad_folio_ctrl  UNIQUE (id_entidad, folio_control)
);

CREATE TABLE d2_acervo.siged_outbox (
    id_evento               BIGSERIAL    PRIMARY KEY,
    folio_digital           UUID         NOT NULL UNIQUE REFERENCES d2_acervo.certificado_dec(folio_digital),
    payload_publico         JSONB        NOT NULL, -- Metadatos públicos mínimos para consulta QR
    estatus                 VARCHAR(20)  NOT NULL DEFAULT 'PENDIENTE'
                            CHECK (estatus IN ('PENDIENTE', 'PUBLICADO', 'ERROR')),
    reintentos              INTEGER      NOT NULL DEFAULT 0,
    ultimo_error            VARCHAR(255),
    creado_en               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    publicado_en            TIMESTAMPTZ
);

CREATE INDEX idx_fea_entidad_estado ON d2_acervo.transaccion_fea(id_entidad, estado);
CREATE INDEX idx_dec_entidad_fecha  ON d2_acervo.certificado_dec(id_entidad, fecha_sep_ipes DESC);
CREATE INDEX idx_outbox_pendiente   ON d2_acervo.siged_outbox(estatus, creado_en) WHERE estatus <> 'PUBLICADO';

-- ============================================================================
-- ESQUEMA D3: BITÁCORA INMUTABLE DE AUDITORÍA (APPEND-ONLY — ADR-04 / ASVS V7.2)
-- ============================================================================

CREATE TABLE d3_auditoria.bitacora_eventos (
    id_evento               BIGSERIAL    PRIMARY KEY,
    trace_id                UUID         NOT NULL,
    timestamp_utc           TIMESTAMPTZ  NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    actor_rol               VARCHAR(30)  NOT NULL, -- IPES_CLIENT, ADMIN_SEP, AUDITOR_SEP, SISTEMA
    id_entidad              VARCHAR(20),
    ip_origen               INET,
    operacion               VARCHAR(60)  NOT NULL, -- AUTH_FEA, TIMBRADO, CONSULTA, ALTA_IPES, etc.
    folio_transaccion_fea   VARCHAR(50),
    folio_digital           UUID,
    codigo_http             SMALLINT     NOT NULL,
    codigo_sep              INTEGER      NOT NULL, -- 0 = Ok | 101-599 = Error controlado
    sha256_referencia       CHAR(64),
    detalle_seguro          VARCHAR(500) NOT NULL  -- Mensaje redactado (nunca secretos ni .key)
);

CREATE INDEX idx_audit_timestamp    ON d3_auditoria.bitacora_eventos(timestamp_utc DESC);
CREATE INDEX idx_audit_trace_id     ON d3_auditoria.bitacora_eventos(trace_id);
CREATE INDEX idx_audit_entidad_cod  ON d3_auditoria.bitacora_eventos(id_entidad, codigo_sep);

-- ============================================================================
-- CARGA SEMILLA DE CATÁLOGOS BASE SEP v3.0 (D1)
-- ============================================================================
INSERT INTO d1_padron.catalogo_sep (tipo_catalogo, clave_sep, descripcion) VALUES
('TIPO_CERTIFICACION', '79', 'Certificado Total'),
('TIPO_CERTIFICACION', '80', 'Certificado Parcial'),
('TIPO_ASIGNATURA', '263', 'Obligatoria'),
('TIPO_ASIGNATURA', '264', 'Optativa'),
('TIPO_ASIGNATURA', '265', 'Adicional'),
('TIPO_ASIGNATURA', '266', 'Complementaria'),
('GENERO', '250', 'Mujer'),
('GENERO', '251', 'Hombre'),
('NIVEL_ESTUDIOS', '81', 'Licenciatura'),
('NIVEL_ESTUDIOS', '82', 'Especialidad'),
('NIVEL_ESTUDIOS', '83', 'Maestría'),
('NIVEL_ESTUDIOS', '84', 'Doctorado')
ON CONFLICT (tipo_catalogo, clave_sep) DO NOTHING;

-- ============================================================================
-- SEGREGACIÓN DE PRIVILEGIOS EN BASE DE DATOS (OWASP ASVS V4.3 & ADR-04)
-- ============================================================================
-- Nota: Las contraseñas se inyectan mediante Vault / variables de entorno en despliegue.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sep_app_operativo') THEN
        CREATE ROLE sep_app_operativo LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sep_audit_writer') THEN
        CREATE ROLE sep_audit_writer LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sep_audit_reader') THEN
        CREATE ROLE sep_audit_reader LOGIN;
    END IF;
END $$;

-- 1. Rol operativo del componente (D1 solo lectura + D2 lectura/escritura controlada)
REVOKE ALL ON SCHEMA d1_padron, d2_acervo, d3_auditoria FROM PUBLIC;
GRANT USAGE ON SCHEMA d1_padron, d2_acervo TO sep_app_operativo;
GRANT SELECT ON ALL TABLES IN SCHEMA d1_padron TO sep_app_operativo;
GRANT SELECT, INSERT, UPDATE ON d2_acervo.transaccion_fea, d2_acervo.siged_outbox TO sep_app_operativo;
GRANT SELECT, INSERT ON d2_acervo.certificado_dec TO sep_app_operativo; -- Sin UPDATE ni DELETE sobre XML timbrados
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA d2_acervo TO sep_app_operativo;

-- 2. Rol escritor de bitácora D3 (ESTRICTO APPEND-ONLY: únicamente INSERT)
GRANT USAGE ON SCHEMA d3_auditoria TO sep_audit_writer;
GRANT INSERT ON d3_auditoria.bitacora_eventos TO sep_audit_writer;
GRANT USAGE, SELECT ON SEQUENCE d3_auditoria.bitacora_eventos_id_evento_seq TO sep_audit_writer;
REVOKE UPDATE, DELETE, TRUNCATE ON d3_auditoria.bitacora_eventos FROM sep_audit_writer;

-- 3. Rol auditor DGAIR / SEP (SOLO LECTURA sobre D3 y metadatos de D1)
GRANT USAGE ON SCHEMA d3_auditoria, d1_padron TO sep_audit_reader;
GRANT SELECT ON d3_auditoria.bitacora_eventos TO sep_audit_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA d1_padron TO sep_audit_reader;
