import path from 'node:path';
import { fileURLToPath } from 'node:url';
import mysql from 'mysql2/promise';
import bcrypt from 'bcrypt';
import dotenv from 'dotenv';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../.env') });

const SALT_ROUNDS = 12;

// Same validation rules auth.js applies on admin-initiated account creation.
function validateAdminSeed({ name, email, password }) {
  const errors = [];

  if (!name || typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) {
    errors.push('ADMIN_NAME must be 2-100 characters.');
  }
  if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    errors.push('ADMIN_EMAIL must be a valid email address.');
  }
  if (
    typeof password !== 'string' ||
    password.length < 8 ||
    Buffer.byteLength(password) > 72
  ) {
    errors.push('ADMIN_PASSWORD must be 8-72 characters (bcrypt limit).');
  }

  return errors;
}

async function seedAdmin() {
  const database = process.env.DB_NAME || 'vulneralens_db';

  if (!/^[A-Za-z0-9_]+$/.test(database)) {
    console.error('DB_NAME may only contain letters, numbers and underscores.');
    process.exit(1);
  }

  const name = (process.env.ADMIN_NAME || '').trim();
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD ?? '';

  const validationErrors = validateAdminSeed({ name, email, password });
  if (validationErrors.length > 0) {
    console.error('ADMIN SEED FAILED — invalid configuration:');
    for (const err of validationErrors) console.error(`  - ${err}`);
    console.error('Set ADMIN_NAME, ADMIN_EMAIL and ADMIN_PASSWORD in backend/.env and re-run `npm run db:seed`.');
    process.exitCode = 1;
    return;
  }

  const connectionConfig = {
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT) || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD ?? '',
    database,
    connectTimeout: 5000,
  };

  let connection;
  try {
    connection = await mysql.createConnection(connectionConfig);

    const [[{ total }]] = await connection.query('SELECT COUNT(*) AS total FROM users');

    if (total > 0) {
      console.log(`SKIP: ${total} user(s) already exist — admin seed is a no-op.`);
      return;
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
    const [result] = await connection.execute(
      'INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)',
      [name, email, passwordHash, 'administrator']
    );

    console.log(`OK: administrator "${email}" created (user #${result.insertId}).`);
    console.log('You can now sign in with ADMIN_EMAIL / ADMIN_PASSWORD.');
    console.log('Change this password from the app once you have a password-change flow.');
  } catch (err) {
    console.error('ADMIN SEED FAILED');
    console.error('Code:', err.code);
    console.error('Message:', err.sqlMessage || err.message);
    process.exitCode = 1;
  } finally {
    if (connection) await connection.end();
  }
}

await seedAdmin();