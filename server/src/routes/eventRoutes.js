const express = require("express");
const {
    authenticateDeviceToken
} = require("../middleware/deviceAuth");
const {
    ingestEventBatch
} = require("../controllers/eventController");

const router = express.Router();

router.post(
    "/batch",
    authenticateDeviceToken,
    ingestEventBatch
);

module.exports = router;
