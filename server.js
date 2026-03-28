import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import { MongoClient, ObjectId } from 'mongodb';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const htmlPath = path.join(__dirname, 'fashion_store.html');
const seedProducts = [
  { id: 1, name: 'Linen Wrap Dress', brand: 'VOGA Studio', category: 'Women', price: 2499, old: 3200, icon: 'Dress', badge: 'New', tag: 'New' },
  { id: 2, name: 'Oversized Blazer', brand: 'Forme', category: 'Women', price: 4199, old: null, icon: 'Blazer', badge: null, tag: 'Trending' },
  { id: 3, name: 'Classic White Tee', brand: 'Basics Co.', category: 'Men', price: 799, old: 1200, icon: 'Tee', badge: 'Sale', tag: 'Sale' },
  { id: 4, name: 'Slim Fit Chinos', brand: 'Thread & Co.', category: 'Men', price: 1899, old: null, icon: 'Chinos', badge: 'New', tag: 'New' },
  { id: 5, name: 'Canvas Tote Bag', brand: 'Earthen', category: 'Accessories', price: 1299, old: 1800, icon: 'Tote', badge: 'Sale', tag: 'Sale' },
  { id: 6, name: 'Leather Belt', brand: 'VOGA Studio', category: 'Accessories', price: 999, old: null, icon: 'Belt', badge: null, tag: 'Trending' },
  { id: 7, name: 'Suede Chelsea Boots', brand: 'Stride', category: 'Footwear', price: 5499, old: 7200, icon: 'Boots', badge: 'Sale', tag: 'Sale' },
  { id: 8, name: 'Linen Shirt', brand: 'Forme', category: 'Men', price: 2299, old: null, icon: 'Shirt', badge: 'New', tag: 'New' },
  { id: 9, name: 'Floral Midi Skirt', brand: 'Bloom', category: 'Women', price: 1699, old: null, icon: 'Skirt', badge: 'Trending', tag: 'Trending' },
  { id: 10, name: 'Woven Sun Hat', brand: 'Earthen', category: 'Accessories', price: 899, old: 1200, icon: 'Hat', badge: 'New', tag: 'New' },
  { id: 11, name: 'White Sneakers', brand: 'Stride', category: 'Footwear', price: 3299, old: null, icon: 'Sneakers', badge: null, tag: 'Trending' },
  { id: 12, name: 'Denim Jacket', brand: 'Thread & Co.', category: 'Men', price: 3499, old: 4500, icon: 'Jacket', badge: 'Sale', tag: 'Sale' }
];

function readEnvFile() {
  try {
    const envText = readFileSync(path.join(__dirname, '.env'), 'utf8');
    for (const line of envText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const index = trimmed.indexOf('=');
      if (index === -1) continue;
      const key = trimmed.slice(0, index).trim();
      const value = trimmed.slice(index + 1).trim();
      if (key && !process.env[key]) {
        process.env[key] = value;
      }
    }
  } catch {}
}

readEnvFile();

const mongoUri = process.env.MONGODB_URI;
const dbName = process.env.MONGODB_DB_NAME || 'fashionstore';
const port = Number(process.env.PORT || 3000);
if (!mongoUri) {
  throw new Error('Missing MONGODB_URI. Add it to a .env file or your environment variables.');
}

const mongoClient = new MongoClient(mongoUri, {
  serverSelectionTimeoutMS: 10000
});
let db;

async function getDb() {
  if (!db) {
    await mongoClient.connect();
    db = mongoClient.db(dbName);
    await db.collection('users').createIndex({ email: 1 }, { unique: true });
    await db.collection('orders').createIndex({ userId: 1, createdAt: -1 });
    await db.collection('products').createIndex({ id: 1 }, { unique: true });
  }
  return db;
}

async function initializeDatabase() {
  const database = await getDb();
  await database.command({ ping: 1 });
  const productCount = await database.collection('products').countDocuments();
  if (productCount === 0) {
    await database.collection('products').insertMany(seedProducts);
    console.log(`Seeded ${seedProducts.length} products into MongoDB`);
  }
}

function json(res, statusCode, payload) {
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function notFound(res) {
  res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify({ error: 'Not found' }));
}

function getPublicErrorMessage(error) {
  if (!error) return 'Internal server error.';

  const message = String(error.message || '');
  if (message.includes('TLSV1_ALERT_INTERNAL_ERROR') || message.includes('SSL')) {
    return 'MongoDB TLS connection failed. Check Atlas Network Access, database user credentials, and local firewall/antivirus.';
  }
  if (message.includes('bad auth') || message.includes('Authentication failed')) {
    return 'MongoDB authentication failed. Recheck the Atlas database username and password in .env.';
  }
  if (message.includes('ReplicaSetNoPrimary') || message.includes('Server selection timed out')) {
    return 'MongoDB Atlas could not be reached. Check your internet connection and Atlas IP allow list.';
  }

  return 'Internal server error.';
}

function createPasswordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derivedKey}`;
}

function verifyPassword(password, storedHash) {
  const [salt, hash] = storedHash.split(':');
  const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(derivedKey, 'hex'));
}

function sanitizeUser(user) {
  return {
    id: user._id.toString(),
    firstName: user.firstName,
    lastName: user.lastName,
    email: user.email,
    phone: user.phone || ''
  };
}

async function handleProductsList(req, res) {
  const database = await getDb();
  const products = await database.collection('products').find({}).sort({ id: 1 }).toArray();
  return json(res, 200, {
    products: products.map(({ _id, ...product }) => product)
  });
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

function formatOrder(doc) {
  return {
    id: doc.orderNumber,
    date: new Date(doc.createdAt).toLocaleDateString('en-IN', {
      day: 'numeric',
      month: 'short',
      year: 'numeric'
    }),
    total: doc.total,
    status: doc.status,
    items: doc.items
  };
}

async function handleSignup(req, res) {
  const { firstName, lastName, email, password, phone } = await readJsonBody(req);
  if (!firstName || !lastName || !email || !password) {
    return json(res, 400, { error: 'First name, last name, email, and password are required.' });
  }

  const database = await getDb();
  const normalizedEmail = String(email).trim().toLowerCase();
  const user = {
    firstName: String(firstName).trim(),
    lastName: String(lastName).trim(),
    email: normalizedEmail,
    phone: String(phone || '').trim(),
    passwordHash: createPasswordHash(String(password)),
    createdAt: new Date()
  };

  try {
    const result = await database.collection('users').insertOne(user);
    console.log(`User created: ${normalizedEmail} (${result.insertedId.toString()})`);
    return json(res, 201, { user: sanitizeUser({ ...user, _id: result.insertedId }) });
  } catch (error) {
    if (error.code === 11000) {
      return json(res, 409, { error: 'An account with this email already exists.' });
    }
    throw error;
  }
}

async function handleLogin(req, res) {
  const { email, password } = await readJsonBody(req);
  if (!email || !password) {
    return json(res, 400, { error: 'Email and password are required.' });
  }

  const database = await getDb();
  const user = await database.collection('users').findOne({ email: String(email).trim().toLowerCase() });
  if (!user || !verifyPassword(String(password), user.passwordHash)) {
    return json(res, 401, { error: 'Invalid email or password.' });
  }

  return json(res, 200, { user: sanitizeUser(user) });
}

async function handleOrdersList(req, res, url) {
  const userId = url.searchParams.get('userId');
  if (!userId) {
    return json(res, 400, { error: 'userId is required.' });
  }

  const database = await getDb();
  if (!ObjectId.isValid(userId)) {
    return json(res, 400, { error: 'Invalid userId.' });
  }
  const orders = await database
    .collection('orders')
    .find({ userId: new ObjectId(userId) })
    .sort({ createdAt: -1 })
    .toArray();

  return json(res, 200, { orders: orders.map(formatOrder) });
}

async function handleOrdersCreate(req, res) {
  const { userId, items, subtotal, shipping, total } = await readJsonBody(req);
  if (!userId || !Array.isArray(items) || items.length === 0) {
    return json(res, 400, { error: 'A signed-in user and at least one cart item are required.' });
  }
  if (!ObjectId.isValid(userId)) {
    return json(res, 400, { error: 'Invalid userId.' });
  }

  const order = {
    userId: new ObjectId(userId),
    orderNumber: `ORD-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
    items: items.map(item => ({
      name: item.name,
      icon: item.icon,
      size: item.size || 'M',
      qty: Number(item.qty) || 1,
      price: Number(item.price) || 0
    })),
    subtotal: Number(subtotal) || 0,
    shipping: Number(shipping) || 0,
    total: Number(total) || 0,
    status: 'processing',
    createdAt: new Date()
  };

  const database = await getDb();
  const result = await database.collection('orders').insertOne(order);
  console.log(`Order created: ${order.orderNumber} (${result.insertedId.toString()}) for user ${userId}`);

  return json(res, 201, { order: formatOrder(order) });
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/') {
      const html = await readFile(htmlPath, 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/health') {
      const database = await getDb();
      await database.command({ ping: 1 });
      return json(res, 200, { ok: true, database: dbName });
    }

    if (req.method === 'GET' && url.pathname === '/api/products') {
      await handleProductsList(req, res);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/signup') {
      await handleSignup(req, res);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/login') {
      await handleLogin(req, res);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/orders') {
      await handleOrdersList(req, res, url);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/orders') {
      await handleOrdersCreate(req, res);
      return;
    }

    notFound(res);
  } catch (error) {
    const statusCode = error instanceof SyntaxError ? 400 : 500;
    console.error('Request failed:', error);
    json(res, statusCode, {
      error: statusCode === 400 ? 'Invalid JSON payload.' : getPublicErrorMessage(error)
    });
  }
});

server.listen(port, async () => {
  console.log(`Fashion Store server running at http://localhost:${port}`);

  try {
    await initializeDatabase();
    console.log(`MongoDB connected to database "${dbName}"`);
  } catch (error) {
    console.error('MongoDB connection failed. Check your MONGODB_URI and Atlas network access.');
    console.error(error.message);
  }
});
