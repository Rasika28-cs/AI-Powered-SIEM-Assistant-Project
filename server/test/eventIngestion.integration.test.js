const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");
const dotenv = require("dotenv");

dotenv.config({ path: path.join(__dirname, "../.env") });

const app = require("../src/app");
const pool = require("../src/config/db");

test("authenticated batch ingestion integration", async () => {
    const deviceId = crypto.randomUUID();
    const apiKey = crypto.randomBytes(32).toString("hex");
    const apiKeyHash = crypto.createHash("sha256").update(apiKey).digest("hex");

    const server = app.listen(0);
    await new Promise(resolve => server.once("listening", resolve));

    const baseUrl = `http://127.0.0.1:${server.address().port}/api/v1/events/batch`;

    const makeEvent = () => ({
        event_uid: crypto.randomUUID(),
        schema_version: "1.0",
        device_id: deviceId,
        event_id: 4625,
        event_type: "login_failed",
        event_category: "authentication",
        timestamp: "2026-12-17T10:30:00Z",
        username: "integration_test_user",
        source_ip: "192.168.1.10",
        computer: "TEST-PC",
        provider: "Microsoft-Windows-Security-Auditing",
        logon_type: 3,
        source_os: "Windows",
        raw_event_data: { test: true },
        parsing_status: "success",
        parsing_warnings: []
    });

    try {
        await pool.query(
            `INSERT INTO devices
             (device_id, hostname, agent_name, agent_version, api_key_hash, status)
             VALUES ($1, $2, $3, $4, $5, 'active')`,
            [deviceId, "INTEGRATION-TEST-PC", "Test-Agent", "1.0.0", apiKeyHash]
        );

        const unauthorized = await fetch(baseUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ events: [makeEvent()] })
        });
        assert.equal(unauthorized.status, 401);

        const first = makeEvent();
        const second = makeEvent();

        const response = await fetch(baseUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${apiKey}`
            },
            body: JSON.stringify({ events: [first, second] })
        });

        assert.equal(response.status, 200);
        const result = await response.json();
        assert.equal(result.data.received, 2);
        assert.equal(result.data.stored, 2);
        assert.equal(result.data.duplicates, 0);

        const duplicateResponse = await fetch(baseUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${apiKey}`
            },
            body: JSON.stringify({ events: [first] })
        });

        const duplicateResult = await duplicateResponse.json();
        assert.equal(duplicateResponse.status, 200);
        assert.equal(duplicateResult.data.stored, 0);
        assert.equal(duplicateResult.data.duplicates, 1);

        const third = makeEvent();
        const invalid = makeEvent();
        invalid.device_id = crypto.randomUUID();

        const mixedResponse = await fetch(baseUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${apiKey}`
            },
            body: JSON.stringify({ events: [third, invalid] })
        });

        const mixedResult = await mixedResponse.json();
        assert.equal(mixedResponse.status, 207);
        assert.equal(mixedResult.data.stored, 1);
        assert.equal(mixedResult.data.rejected, 1);

        const stored = await pool.query(
            `SELECT event_uid, target_user, event_timestamp, computer,
                    event_category, raw_event_data, parsing_status
             FROM security_events
             WHERE device_id = $1`,
            [deviceId]
        );

        assert.equal(stored.rowCount, 3);
        assert.ok(stored.rows.every(row => row.target_user === "integration_test_user"));
        assert.ok(stored.rows.every(row => row.computer === "TEST-PC"));


        const rollbackFirst = makeEvent();
        const rollbackSecond = makeEvent();
        rollbackSecond.source_ip = "192.168.1.10".padEnd(46, "X");

        const rollbackResponse = await fetch(baseUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${apiKey}`
            },
            body: JSON.stringify({ events: [rollbackFirst, rollbackSecond] })
        });

        assert.equal(rollbackResponse.status, 500);

        const rollbackCheck = await pool.query(
            "SELECT id FROM security_events WHERE event_uid = $1",
            [rollbackFirst.event_uid]
        );

        assert.equal(rollbackCheck.rowCount, 0);
        console.log("Transaction rollback verified.");
        console.log("Integration checks passed: authentication, batch insert, duplicate handling, partial rejection and DB mapping.");

    } finally {
        await pool.query("DELETE FROM security_events WHERE device_id = $1", [deviceId]);
        await pool.query("DELETE FROM devices WHERE device_id = $1", [deviceId]);
        await new Promise(resolve => server.close(resolve));
        await pool.end();
    }
});

