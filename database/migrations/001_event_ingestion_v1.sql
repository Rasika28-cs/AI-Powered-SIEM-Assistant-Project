BEGIN;

-- Preserve the existing table and make incomplete event fields nullable.
ALTER TABLE security_events
    ALTER COLUMN event_id DROP NOT NULL,
    ALTER COLUMN event_type DROP NOT NULL,
    ALTER COLUMN event_timestamp DROP NOT NULL;

-- Event UID is separate from the Windows event ID.
ALTER TABLE security_events
    ADD COLUMN event_uid UUID NOT NULL,
    ADD CONSTRAINT security_events_event_uid_key UNIQUE (event_uid);

-- Contract version and additional normalized fields.
ALTER TABLE security_events
    ADD COLUMN schema_version VARCHAR(10) NOT NULL,
    ADD COLUMN event_category VARCHAR(100),
    ADD COLUMN computer VARCHAR(255),
    ADD COLUMN provider TEXT,
    ADD COLUMN source_os VARCHAR(100);

-- Preserve original event data and parsing information.
ALTER TABLE security_events
    ADD COLUMN raw_event_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN parsing_status VARCHAR(20) NOT NULL,
    ADD COLUMN parsing_warnings JSONB NOT NULL DEFAULT '[]'::jsonb;

-- v1.0 requires integer logon_type.
ALTER TABLE security_events
    ALTER COLUMN logon_type TYPE INTEGER
    USING (
        CASE
            WHEN logon_type IS NULL OR BTRIM(logon_type) = '' THEN NULL
            ELSE BTRIM(logon_type)::INTEGER
        END
    );

-- Enforce the agreed parsing status values.
ALTER TABLE security_events
    ADD CONSTRAINT security_events_parsing_status_check
    CHECK (parsing_status IN ('success', 'partial', 'failed'));

ALTER TABLE security_events
    ADD CONSTRAINT security_events_schema_version_check
    CHECK (schema_version = '1.0');

COMMIT;
