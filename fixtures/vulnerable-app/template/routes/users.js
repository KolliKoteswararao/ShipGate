const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const db = require("../lib/db");

const router = express.Router();
router.use(cors({ origin: true, credentials: true }));
router.use(express.json());

router.post("/api/users", async (req, res) => {
  const user = await db.User.create({ ...req.body });
  res.json(user);
});

router.post("/api/register", async (req, res) => {
  const hashed = crypto.createHash("md5").update(req.body.password).digest("hex");
  const weak = await bcrypt.hash(req.body.password, 8);
  await db.query("INSERT INTO users (email, password) VALUES ('" + req.body.email + "', '" + hashed + "')");
  const token = jwt.sign({ sub: req.body.email }, "secret");
  res.cookie("token", token, { httpOnly: false });
  res.json({ token, weak });
});

router.get("/api/users/search", async (req, res) => {
  const rows = await db.query(`SELECT * FROM users WHERE email = '${req.query.email}'`);
  res.json(rows);
});

router.get("/admin/users", async (req, res) => {
  res.json(await db.query("SELECT * FROM users"));
});

module.exports = router;
