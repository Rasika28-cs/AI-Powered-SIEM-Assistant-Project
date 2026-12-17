const pool = require("../config/db");

const uuidRegex =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const isNullableString = (value) =>
    value === null || typeof value === "string";

const validateEvent = (event, authenticatedDeviceId) => {
    const errors = [];

    if (!event || typeof event !== "object" || Array.isArray(event)) {
        return ["Event must be a JSON object"];
    }

    if (typeof event.event_uid !== "string" || !uuidRegex.test(event.event_uid)) {
        errors.push("event_uid must be a valid UUID");
    }

    if (event.schema_version !== "1.0") {
        errors.push('schema_version must be "1.0"');
    }

    if (
        typeof event.device_id !== "string" ||
        !uuidRegex.test(event.device_id)
    ) {
        errors.push("device_id must be a valid UUID");
    } else if (event.device_id !== authenticatedDeviceId) {
        errors.push("Event device_id does not match authenticated device");
    }

    if (
        event.event_id !== null &&
        (!Number.isInteger(event.event_id))
    ) {
        errors.push("event_id must be an integer or null");
    }

    if (!isNullableString(event.event_type)) {
        errors.push("event_type must be a string or null");
    }

    if (!isNullableString(event.event_category)) {
        errors.push("event_category must be a string or null");
    }

    if (event.timestamp !== null) {
        const isUtcIsoTimestamp =
            typeof event.timestamp === "string" &&
            /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$/.test(event.timestamp) &&
            !Number.isNaN(Date.parse(event.timestamp));

        if (!isUtcIsoTimestamp) {
            errors.push("timestamp must be a valid ISO 8601 UTC timestamp or null");
        }
    }

    const stringFields = [
        "username",
        "source_ip",
        "computer",
        "provider",
        "source_os"
    ];

    for (const field of stringFields) {
        if (!isNullableString(event[field])) {
            errors.push(`${field} must be a string or null`);
        }
    }

    if (
        event.logon_type !== null &&
        !Number.isInteger(event.logon_type)
    ) {
        errors.push("logon_type must be an integer or null");
    }

    if (
        !event.raw_event_data ||
        typeof event.raw_event_data !== "object" ||
        Array.isArray(event.raw_event_data)
    ) {
        errors.push("raw_event_data must be a JSON object");
    }

    if (!["success", "partial", "failed"].includes(event.parsing_status)) {
        errors.push("parsing_status must be success, partial or failed");
    }

    if (
        !Array.isArray(event.parsing_warnings) ||
        !event.parsing_warnings.every(
            (warning) => typeof warning === "string"
        )
    ) {
        errors.push("parsing_warnings must be an array of strings");
    }

    return errors;
};

const ingestEventBatch = async (req, res) => {
    const events = req.body?.events;

    if (!Array.isArray(events) || events.length === 0) {
        return res.status(400).json({
            status: "error",
            message: "Request must contain a non-empty events array"
        });
    }

    const validEvents = [];
    const rejectedEvents = [];

    events.forEach((event, index) => {
        const errors = validateEvent(event, req.device.device_id);

        if (errors.length > 0) {
            rejectedEvents.push({ index, errors });
        } else {
            validEvents.push(event);
        }
    });

    let stored = 0;
    let duplicates = 0;
    let client;

    try {
        if (validEvents.length > 0) {
            client = await pool.connect();

            await client.query("BEGIN");

            for (const event of validEvents) {
                const result = await client.query(
                    `INSERT INTO security_events (
                        device_id,
                        event_id,
                        event_type,
                        event_timestamp,
                        target_user,
                        logon_type,
                        source_ip,
                        event_uid,
                        schema_version,
                        event_category,
                        computer,
                        provider,
                        source_os,
                        raw_event_data,
                        parsing_status,
                        parsing_warnings
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, $6, $7, $8,
                        $9, $10, $11, $12, $13, $14, $15, $16
                    )
                    ON CONFLICT (event_uid) DO NOTHING
                    RETURNING id`,
                    [
                        req.device.device_id,
                        event.event_id,
                        event.event_type,
                        event.timestamp,
                        event.username,
                        event.logon_type,
                        event.source_ip,
                        event.event_uid,
                        event.schema_version,
                        event.event_category,
                        event.computer,
                        event.provider,
                        event.source_os,
                        JSON.stringify(event.raw_event_data),
                        event.parsing_status,
                        JSON.stringify(event.parsing_warnings)
                    ]
                );

                if (result.rowCount === 1) {
                    stored++;
                } else {
                    duplicates++;
                }
            }

            await client.query("COMMIT");
        }

        const rejected = rejectedEvents.length;

        return res.status(rejected > 0 ? 207 : 200).json({
            status: rejected > 0 ? "partial_success" : "success",
            message: "Events processed",
            data: {
                received: events.length,
                stored,
                duplicates,
                rejected
            },
            rejected_events: rejectedEvents
        });

    } catch (error) {
        if (client) {
            try {
                await client.query("ROLLBACK");
            } catch (rollbackError) {
                console.error("Transaction rollback error:", rollbackError.message);
            }
        }

        console.error("Event ingestion error:", error.message);

        return res.status(500).json({
            status: "error",
            message: "Event ingestion failed"
        });

    } finally {
        if (client) {
            client.release();
        }
    }
};

module.exports = { ingestEventBatch, validateEvent };
