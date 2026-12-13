import db from "../../lib/db";
export default async function handler(req, res) {
  await db.query("DELETE FROM users");
  res.status(200).json({ seeded: true });
}
