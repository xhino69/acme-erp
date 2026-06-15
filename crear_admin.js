const b = require('bcryptjs');
const { Pool } = require('pg');

const pool = new Pool({
  host: 'db',
  port: 5432,
  database: 'acme_erp',
  user: 'acme_admin',
  password: 'acme1234'
});

async function main() {
  const hash = await b.hash('admin123', 10);
  console.log('Hash generado:', hash);
  await pool.query('DELETE FROM users WHERE username=$1', ['admin']);
  await pool.query(
    'INSERT INTO users(username, password_hash, role) VALUES($1,$2,$3)',
    ['admin', hash, 'admin']
  );
  console.log('Usuario admin creado OK');
  console.log('Password: admin123');
  pool.end();
}

main().catch(console.error);