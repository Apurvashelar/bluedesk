const express = require("express");
require("dotenv").config({ path: __dirname + "/config/.env" });
const helper = require("./utils/helper");
const app = express();
app.get("/api/listings", (req, res) => res.json([{ id: 1, price: helper.formatPrice(250000) }]));
app.listen(process.env.PORT || 5000);
