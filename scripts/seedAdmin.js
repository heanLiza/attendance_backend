require("dotenv").config();
const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");

async function main() {
  const pool = mysql.createPool({
    host: process.env.DB_HOST || "127.0.0.1",
    user: process.env.DB_USER || "root",
    password: process.env.DB_PASS || "",
    database: process.env.DB_NAME || "attendance_db",
  });

  const email = "admin@test.com";
  const password = "Passw0rd!";
  const fullName = "System Admin";

  const [existing] = await pool.query("SELECT id FROM users WHERE email = ?", [
    email,
  ]);
  const hash = await bcrypt.hash(password, 10);

  if (existing.length) {
    await pool.query(
      "UPDATE users SET full_name = ?, password_hash = ?, is_email_verified = 1, is_active = 1, role = 'admin' WHERE email = ?",
      [fullName, hash, email],
    );
    console.log("Updated admin user:", email, "/", password);
  } else {
    await pool.query(
      `INSERT INTO users (full_name, email, password_hash, is_email_verified, is_active, role)
       VALUES (?, ?, ?, 1, 1, 'admin')`,
      [fullName, email, hash],
    );
    console.log("Created admin user:", email, "/", password);
  }

  await pool.end();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
