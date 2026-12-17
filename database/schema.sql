CREATE TABLE IF NOT EXISTS devices (
    id BIGSERIAL PRIMARY KEY,
    device_id UUID NOT NULL UNIQUE,
    hostname VARCHAR(255) NOT NULL,
    os_name VARCHAR(100),
    os_version TEXT,
    architecture VARCHAR(100),
    processor TEXT,
    agent_name VARCHAR(100) NOT NULL,
    agent_version VARCHAR(50) NOT NULL,
    api_key_hash TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive', 'blocked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    event_id INTEGER,
    event_type VARCHAR(100),
    event_timestamp TIMESTAMPTZ,
    target_user VARCHAR(255),
    logon_type INTEGER,
    source_ip VARCHAR(45),
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    event_uid UUID NOT NULL UNIQUE,
    schema_version VARCHAR(10) NOT NULL
        CHECK (schema_version = '1.0'),
    event_category VARCHAR(100),
    computer VARCHAR(255),
    provider TEXT,
    source_os VARCHAR(100),
    raw_event_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    parsing_status VARCHAR(20) NOT NULL
        CHECK (parsing_status IN ('success', 'partial', 'failed')),
    parsing_warnings JSONB NOT NULL DEFAULT '[]'::jsonb
);
