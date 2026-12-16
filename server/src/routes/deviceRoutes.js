const express = require("express");
const {
    registerDevice,
    authenticateDevice
} = require("../controllers/deviceController");

const router = express.Router();

router.post("/register", registerDevice);
router.post("/authenticate", authenticateDevice);

module.exports = router;
