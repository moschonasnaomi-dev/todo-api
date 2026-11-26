import express from 'express';
import mysql from 'mysql2/promise';
import bcrypt from 'bcrypt';
import crypto from 'node:crypto';


const app = express();
app.use(express.json());              // body van requests als JSON inlezen
app.use(express.static('public'));    // docs.html en openapi.yaml serveren

// Databaseverbinding (een pool hergebruikt verbindingen)
const db = mysql.createPool({
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const [type, token] = header.split(' ');

  if (!token || type !== 'Bearer' || token !== process.env.API_TOKEN) {
    return res.status(401).json({ error: 'Ongeldig of ontbrekend token' });
  }
  next();
}

app.post('/register', async (req, res) => {
  const { email, password } = req.body ?? {};

  // Vertrouw nooit zomaar wat de client stuurt
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'email en password zijn verplicht' });
  }
  if (!email.includes('@')) {
    return res.status(400).json({ error: 'email is geen geldig e-mailadres' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'password moet minstens 8 tekens lang zijn' });
  }

  // Bestaat er al een gebruiker met dit e-mailadres?
  const [existingUsers] = await db.query('SELECT id FROM users WHERE email = ?', [email]);
  if (existingUsers.length > 0) {
    return res.status(409).json({ error: 'Dit e-mailadres is al geregistreerd' });
  }

  // Bewaar nooit het wachtwoord zelf, enkel de hash
  const passwordHash = await bcrypt.hash(password, 10);
  const [result] = await db.query(
    'INSERT INTO users (email, password_hash) VALUES (?, ?)',
    [email, passwordHash]
  );

  res.status(201).json({ id: result.insertId, email: email });
});


app.use('/todos', auth); // alleen toegang tot /todos endpoints met geldig token

// Controleert e-mail en wachtwoord.
// Geeft de gebruiker terug, of null als er iets niet klopt.
async function checkLogin(email, password) {
  if (typeof email !== 'string' || typeof password !== 'string') {
    return null;
  }

  const [rows] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
  if (rows.length === 0) {
    return null;
  }

  const user = rows[0];
  const passwordIsCorrect = await bcrypt.compare(password, user.password_hash);
  if (!passwordIsCorrect) {
    return null;
  }

  return user;
}

// Maakt een nieuw token voor een gebruiker en bewaart het in de database.
async function createToken(user) {
  const token = crypto.randomBytes(32).toString('hex');
  await db.query('UPDATE users SET token = ? WHERE id = ?', [token, user.id]);
  return token;
}

// Login: het token zit in het JSON-antwoord
app.post('/login', async (req, res) => {
  const { email, password } = req.body ?? {};

  const user = await checkLogin(email, password);
  if (!user) {
    return res.status(401).json({ error: 'E-mail of wachtwoord is fout' });
  }

  const token = await createToken(user);
  res.json({ token: token });
});


// ... hier komen straks de endpoints ...
app.get('/todos', async (req, res) => {
  const [rows] = await db.query('SELECT * FROM todos ORDER BY id');
  res.json(rows);
});

app.get('/todos/:id', async (req, res) => {
  const [rows] = await db.query('SELECT * FROM todos WHERE id = ?', [req.params.id]);
  if (rows.length === 0) {
    return res.status(404).json({ error: 'Todo niet gevonden' });
  }
  res.json(rows[0]);
});

app.post('/todos', async (req, res) => {
  const { title } = req.body ?? {};
  if (!title) {
    return res.status(400).json({ error: 'title is verplicht' });
  }
  const [result] = await db.query('INSERT INTO todos (title) VALUES (?)', [title]);
  const [rows] = await db.query('SELECT * FROM todos WHERE id = ?', [result.insertId]);
  res.status(201).json(rows[0]);
});

app.put('/todos/:id', async (req, res) => {
  const { title, done } = req.body ?? {};
  if (!title || done === undefined) {
    return res.status(400).json({ error: 'title en done zijn verplicht' });
  }
  const [result] = await db.query(
    'UPDATE todos SET title = ?, done = ? WHERE id = ?',
    [title, done ? 1 : 0, req.params.id]
  );
  if (result.affectedRows === 0) {
    return res.status(404).json({ error: 'Todo niet gevonden' });
  }
  const [rows] = await db.query('SELECT * FROM todos WHERE id = ?', [req.params.id]);
  res.json(rows[0]);
});

app.delete('/todos/:id', async (req, res) => {
  const [result] = await db.query('DELETE FROM todos WHERE id = ?', [req.params.id]);
  if (result.affectedRows === 0) {
    return res.status(404).json({ error: 'Todo niet gevonden' });
  }
  res.status(204).end();
});

// cors allow all
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  next();
});


const port = process.env.PORT || 3000;
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Er liep iets mis op de server' });
});
app.listen(port, () => {
  console.log(`API draait op http://localhost:${port}`);
});
