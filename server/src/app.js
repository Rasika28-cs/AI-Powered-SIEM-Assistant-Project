
const express = require("express");

const app = express();

// Middleware to parse incoming JSON requests
app.use(express.json());

// Health check API
app.get("/api/health", (req, res) => {
    res.status(200).json({
        status: "success",
        message: "SIEM Backend is running"
    });
});

module.exports = app;
