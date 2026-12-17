const crypto = require("crypto");
const pool = require("../config/db");

const authenticateDeviceToken = async (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({
            status: "error",
            message: "Bearer token is required"
        });
    }

    const apiKey = authHeader.slice(7).trim();

    if (!apiKey) {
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
             WHERE api_key_hash = $1
               AND status = 'active'`,
            [apiKeyHash]
        );

        if (result.rowCount === 0) {
            return res.status(401).json({
                status: "error",
                message: "Authentication failed"
            });
        }

        req.device = result.rows[0];

        next();

    } catch (error) {
        console.error("Device token verification error:", error.message);

        return res.status(500).json({
            status: "error",
            message: "Device authentication failed"
        });
    }
};

module.exports = { authenticateDeviceToken };
