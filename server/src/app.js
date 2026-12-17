const express = require("express");
const deviceRoutes = require("./routes/deviceRoutes");
const eventRoutes = require("./routes/eventRoutes");

const app = express();

app.use(express.json());

// Health check API
app.get("/api/health", (req, res) => {
    res.status(200).json({
        status: "success",
        message: "SIEM Backend is running"
    });
});

// Device APIs
app.use("/api/devices", deviceRoutes);

// Event ingestion API
app.use("/api/v1/events", eventRoutes);

module.exports = app;
