const crypto = require("crypto");
const pool = require("../config/db");

const uuidRegex =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const registerDevice = async (req, res) => {
    const {
        device_id,
        hostname,
        os_name,
        os_version,
        architecture,
        processor,
        agent_name,
        agent_version
    } = req.body;

    if (!device_id || !hostname || !agent_name || !agent_version) {
        return res.status(400).json({
            status: "error",
            message: "device_id, hostname, agent_name and agent_version are required"
        });
    }

    if (!uuidRegex.test(device_id)) {
        return res.status(400).json({
            status: "error",
            message: "Invalid device UUID"
        });
    }

    const apiKey = crypto.randomBytes(32).toString("hex");
    const apiKeyHash = crypto
        .createHash("sha256")
        .update(apiKey)
        .digest("hex");

    try {
        const result = await pool.query(
            `INSERT INTO devices (
                device_id, hostname, os_name, os_version,
                architecture, processor, agent_name, agent_version,
                api_key_hash
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            ON CONFLICT (device_id)
            DO UPDATE SET
                hostname = EXCLUDED.hostname,
                os_name = EXCLUDED.os_name,
                os_version = EXCLUDED.os_version,
                architecture = EXCLUDED.architecture,
                processor = EXCLUDED.processor,
                agent_name = EXCLUDED.agent_name,
                agent_version = EXCLUDED.agent_version,
                api_key_hash = EXCLUDED.api_key_hash,
                updated_at = CURRENT_TIMESTAMP
            WHERE devices.status <> 'blocked'
              AND devices.api_key_hash IS NULL
            RETURNING id, device_id, hostname, status, created_at`,
            [
                device_id, hostname, os_name || null,
                os_version || null, architecture || null,
                processor || null, agent_name, agent_version,
                apiKeyHash
            ]
        );

        if (result.rowCount === 0) {
            const existing = await pool.query(
                "SELECT status, api_key_hash FROM devices WHERE device_id = $1",
                [device_id]
            );

            if (existing.rowCount && existing.rows[0].status === "blocked") {
                return res.status(403).json({
                    status: "error",
                    message: "This device is blocked"
                });
            }

            return res.status(409).json({
                status: "error",
                message: "Device is already registered with credentials"
            });
        }

        return res.status(201).json({
            status: "success",
            message: "Device registered successfully. Store this API key securely; it will not be shown again.",
            device: result.rows[0],
            api_key: apiKey
        });

    } catch (error) {
        console.error("Device registration error:", error.message);

        return res.status(500).json({
            status: "error",
            message: "Device registration failed"
        });
    }
};

const authenticateDevice = async (req, res) => {
    const { device_id } = req.body;
    const authHeader = req.headers.authorization;

    if (!device_id || !authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({
            status: "error",
            message: "Device ID and Bearer token are required"
        });
    }

    const apiKey = authHeader.slice(7).trim();

    if (!uuidRegex.test(device_id) || !apiKey) {
        return res.status(401).json({
            status: "error",
            message: "Invalid device credentials"
        });
    }

    const apiKeyHash = crypto
        .createHash("sha256")
        .update(apiKey)
        .digest("hex");

    try {
        const result = await pool.query(
            `SELECT device_id, hostname, status
             FROM devices
             WHERE device_id = $1
               AND api_key_hash = $2
               AND status = 'active'`,
            [device_id, apiKeyHash]
        );

        if (result.rowCount === 0) {
            return res.status(401).json({
                status: "error",
                message: "Authentication failed"
            });
        }

        return res.status(200).json({
            status: "success",
            message: "Device authenticated successfully",
            device: result.rows[0]
        });

    } catch (error) {
        console.error("Device authentication error:", error.message);

        return res.status(500).json({
            status: "error",
            message: "Device authentication failed"
        });
    }
};

module.exports = { registerDevice, authenticateDevice };
