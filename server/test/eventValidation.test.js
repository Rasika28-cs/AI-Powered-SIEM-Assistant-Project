const test = require("node:test");
const assert = require("node:assert/strict");
const { validateEvent } = require("../src/controllers/eventController");

const deviceId = "550e8400-e29b-41d4-a716-446655440000";

const createEvent = () => ({
    event_uid: "123e4567-e89b-42d3-a456-426614174000",
    schema_version: "1.0",
    device_id: deviceId,
    event_id: 4625,
    event_type: "login_failed",
    event_category: "authentication",
    timestamp: "2026-12-17T10:30:00Z",
    username: "admin",
    source_ip: "192.168.1.10",
    computer: "WORKSTATION-01",
    provider: "Microsoft-Windows-Security-Auditing",
    logon_type: 3,
    source_os: "Windows",
    raw_event_data: {},
    parsing_status: "success",
    parsing_warnings: []
});

test("accepts a valid normalized event", () => {
    assert.deepEqual(validateEvent(createEvent(), deviceId), []);
});

test("accepts nullable event_id and timestamp", () => {
    const event = createEvent();
    event.event_id = null;
    event.timestamp = null;
    assert.deepEqual(validateEvent(event, deviceId), []);
});

test("rejects an invalid event_uid", () => {
    const event = createEvent();
    event.event_uid = "not-a-uuid";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("event_uid")));
});

test("rejects UUID containing spaces", () => {
    const event = createEvent();
    event.event_uid = "123e4567- e89b-42d3-a456-426614174000";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("event_uid")));
});

test("rejects a mismatched device_id", () => {
    const event = createEvent();
    event.device_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("does not match")));
});

test("rejects an unsupported schema version", () => {
    const event = createEvent();
    event.schema_version = "2.0";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("schema_version")));
});

test("rejects a string event_id", () => {
    const event = createEvent();
    event.event_id = "4625";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("event_id")));
});

test("rejects an invalid timestamp", () => {
    const event = createEvent();
    event.timestamp = "not-a-date";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("timestamp")));
});

test("rejects an unsupported parsing status", () => {
    const event = createEvent();
    event.parsing_status = "complete";
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("parsing_status")));
});

test("rejects missing raw_event_data", () => {
    const event = createEvent();
    delete event.raw_event_data;
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("raw_event_data")));
});

test("rejects non-string parsing warnings", () => {
    const event = createEvent();
    event.parsing_warnings = [123];
    assert.ok(validateEvent(event, deviceId).some(e => e.includes("parsing_warnings")));
});

test("rejects a non-object event", () => {
    assert.ok(validateEvent(null, deviceId).length > 0);
});
