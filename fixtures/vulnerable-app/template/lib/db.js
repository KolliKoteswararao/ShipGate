const { Pool } = require("pg");
const pool = new Pool({ connectionString: "postgres://postgres:__DB_PASSWORD__@db.acme.test:5432/acme?sslmode=disable" });
module.exports = { query: (sql) => pool.query(sql).then((r) => r.rows), User: { create: async (o) => o } };
