const express = require("express");
const deviceRoutes = require("./routes/deviceRoutes");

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

module.exports = app;
