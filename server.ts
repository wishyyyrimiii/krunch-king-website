import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { DEFAULT_RESTAURANT_CONFIG } from './src/data/restaurantConfig.ts';
import { DEFAULT_MENU_ITEMS, MENU_CATEGORIES } from './src/data/menuData.ts';
import { DEFAULT_SPECIAL_DEALS } from './src/data/dealsData.ts';
import type { MenuItem, RestaurantConfig, SpecialDeal } from './src/types/restaurant.ts';

interface PersistedStore {
  config: RestaurantConfig;
  menuItems: MenuItem[];
  deals: SpecialDeal[];
}

interface AdminAuthRecord {
  salt: string;
  hash: string;
  createdAt: string;
}

const PORT = Number(process.env.PORT) || 3000;
const ROOT_DIR = path.resolve(process.cwd());
const DATA_DIR = path.resolve(ROOT_DIR, 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'store.json');
const ADMIN_AUTH_PATH = path.resolve(DATA_DIR, 'admin-auth.json');

// Session signing key stays strictly in memory if env secret is not provided
const SESSION_SECRET =
  process.env.ADMIN_SESSION_SECRET && process.env.ADMIN_SESSION_SECRET.length >= 16
    ? process.env.ADMIN_SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours

// Simple login rate limiter per IP
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function assertConfinedPath(targetPath: string, baseDir: string): string {
  const resolved = path.resolve(targetPath);
  const normalizedBase = path.resolve(baseDir);
  if (resolved !== normalizedBase && !resolved.startsWith(normalizedBase + path.sep)) {
    throw new Error('Invalid storage path');
  }
  return resolved;
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function getDefaultStore(): PersistedStore {
  return {
    config: DEFAULT_RESTAURANT_CONFIG,
    menuItems: DEFAULT_MENU_ITEMS,
    deals: DEFAULT_SPECIAL_DEALS,
  };
}

function readStore(): PersistedStore {
  ensureDataDir();
  const safePath = assertConfinedPath(STORE_PATH, DATA_DIR);
  if (!fs.existsSync(safePath)) {
    return getDefaultStore();
  }
  try {
    const raw = fs.readFileSync(safePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<PersistedStore>;
    return {
      config: parsed.config ?? DEFAULT_RESTAURANT_CONFIG,
      menuItems: Array.isArray(parsed.menuItems) ? parsed.menuItems : DEFAULT_MENU_ITEMS,
      deals: Array.isArray(parsed.deals) ? parsed.deals : DEFAULT_SPECIAL_DEALS,
    };
  } catch {
    return getDefaultStore();
  }
}

function writeStore(nextStore: PersistedStore): void {
  ensureDataDir();
  const safePath = assertConfinedPath(STORE_PATH, DATA_DIR);
  fs.writeFileSync(safePath, JSON.stringify(nextStore, null, 2), 'utf8');
}

function readAdminAuth(): AdminAuthRecord | null {
  ensureDataDir();
  const safePath = assertConfinedPath(ADMIN_AUTH_PATH, DATA_DIR);
  if (!fs.existsSync(safePath)) {
    return null;
  }
  try {
    const raw = fs.readFileSync(safePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AdminAuthRecord>;
    if (typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      return {
        salt: parsed.salt,
        hash: parsed.hash,
        createdAt: String(parsed.createdAt ?? ''),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeAdminAuth(record: AdminAuthRecord): void {
  ensureDataDir();
  const safePath = assertConfinedPath(ADMIN_AUTH_PATH, DATA_DIR);
  fs.writeFileSync(safePath, JSON.stringify(record, null, 2), { encoding: 'utf8', mode: 0o600 });
}

function getEnvPasscode(): string {
  return (process.env.ADMIN_PASSCODE ?? '').trim();
}

function timingSafeCompareStrings(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function verifyPassword(candidate: string): boolean {
  if (!candidate || typeof candidate !== 'string') return false;
  const envPass = getEnvPasscode();
  if (envPass.length > 0) {
    return timingSafeCompareStrings(candidate, envPass);
  }
  const authRecord = readAdminAuth();
  if (!authRecord) return false;
  const derived = crypto.scryptSync(candidate, authRecord.salt, 64);
  const stored = Buffer.from(authRecord.hash, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function issueSessionToken(): string {
  const payload = Buffer.from(
    JSON.stringify({
      role: 'admin',
      exp: Date.now() + SESSION_TTL_MS,
      nonce: crypto.randomBytes(12).toString('hex'),
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string | undefined): boolean {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  if (!payload || !sig) return false;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  if (!timingSafeCompareStrings(sig, expectedSig)) return false;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      role?: string;
      exp?: number;
    };
    if (parsed.role !== 'admin' || typeof parsed.exp !== 'number') return false;
    return Date.now() < parsed.exp;
  } catch {
    return false;
  }
}

function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice('Bearer '.length).trim();
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  if (!verifySessionToken(token)) {
    res.status(401).json({ error: 'Admin authentication required.' });
    return;
  }
  next();
}

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
    return true;
  }
  if (entry.count >= 12) {
    return false;
  }
  entry.count += 1;
  return true;
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Public Storefront Read API
  app.get('/api/store', (_req, res) => {
    const store = readStore();
    res.json({
      categories: MENU_CATEGORIES,
      config: store.config,
      menuItems: store.menuItems,
      deals: store.deals,
    });
  });

  // Admin Auth Status
  app.get('/api/admin/status', (req, res) => {
    const envConfigured = getEnvPasscode().length > 0;
    const claimed = readAdminAuth() !== null;
    const authenticated = verifySessionToken(extractBearerToken(req));
    res.json({
      envConfigured,
      needsSetup: !envConfigured && !claimed,
      authenticated,
    });
  });

  // First-Run Admin Setup (one-time claim when ADMIN_PASSCODE env is unset)
  app.post('/api/admin/setup', (req, res) => {
    if (getEnvPasscode().length > 0) {
      res.status(403).json({
        error: 'Admin passcode is managed via server environment configuration.',
      });
      return;
    }
    if (readAdminAuth() !== null) {
      res.status(409).json({
        error: 'Admin password has already been claimed. Please sign in.',
      });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters long.' });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    writeAdminAuth({ salt, hash, createdAt: new Date().toISOString() });

    const token = issueSessionToken();
    res.status(201).json({ token });
  });

  // Admin Login
  app.post('/api/admin/login', (req, res) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(ip)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes.' });
      return;
    }

    const envConfigured = getEnvPasscode().length > 0;
    const claimed = readAdminAuth() !== null;
    if (!envConfigured && !claimed) {
      res.status(400).json({ error: 'Admin account setup is required first.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!verifyPassword(password)) {
      res.status(401).json({ error: 'Invalid admin password.' });
      return;
    }

    const token = issueSessionToken();
    res.json({ token });
  });

  // Protected Admin Mutations
  app.put('/api/admin/config', requireAdmin, (req, res) => {
    const incoming = req.body?.config as Partial<RestaurantConfig> | undefined;
    if (!incoming || typeof incoming !== 'object') {
      res.status(400).json({ error: 'Invalid restaurant config payload.' });
      return;
    }
    const current = readStore();
    const updatedConfig: RestaurantConfig = {
      ...current.config,
      brandMark: String(incoming.brandMark ?? current.config.brandMark).slice(0, 12),
      businessName: String(incoming.businessName ?? current.config.businessName).slice(0, 80),
      tagline: String(incoming.tagline ?? current.config.tagline).slice(0, 160),
      subtitle: String(incoming.subtitle ?? current.config.subtitle).slice(0, 200),
      locationDisplay: String(incoming.locationDisplay ?? current.config.locationDisplay).slice(0, 300),
      plusCode: String(incoming.plusCode ?? current.config.plusCode).slice(0, 80),
      mapsQuery: String(incoming.mapsQuery ?? current.config.mapsQuery).slice(0, 300),
      currency: String(incoming.currency ?? current.config.currency).slice(0, 12),
      whatsappNumber: String(incoming.whatsappNumber ?? current.config.whatsappNumber).replace(/\D/g, '').slice(0, 20),
      phoneNumber: String(incoming.phoneNumber ?? current.config.phoneNumber).slice(0, 30),
      openingHours: String(incoming.openingHours ?? current.config.openingHours).slice(0, 120),
      instagramUrl: String(incoming.instagramUrl ?? current.config.instagramUrl).slice(0, 250),
      facebookUrl: String(incoming.facebookUrl ?? current.config.facebookUrl).slice(0, 250),
      tiktokUrl: String(incoming.tiktokUrl ?? current.config.tiktokUrl).slice(0, 250),
    };
    writeStore({ ...current, config: updatedConfig });
    res.json({ config: updatedConfig });
  });

  app.put('/api/admin/menu', requireAdmin, (req, res) => {
    const incoming = req.body?.menuItems;
    if (!Array.isArray(incoming)) {
      res.status(400).json({ error: 'Invalid menu items payload.' });
      return;
    }
    const current = readStore();
    writeStore({ ...current, menuItems: incoming as MenuItem[] });
    res.json({ menuItems: incoming });
  });

  app.put('/api/admin/deals', requireAdmin, (req, res) => {
    const incoming = req.body?.deals;
    if (!Array.isArray(incoming)) {
      res.status(400).json({ error: 'Invalid deals payload.' });
      return;
    }
    const current = readStore();
    writeStore({ ...current, deals: incoming as SpecialDeal[] });
    res.json({ deals: incoming });
  });

  app.post('/api/admin/reset', requireAdmin, (_req, res) => {
    const defaults = getDefaultStore();
    writeStore(defaults);
    res.json(defaults);
  });

  // Vite middleware in development, static dist serving in production
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`KRUNCH KING (K²) server listening on port ${PORT}`);
  });
}

startServer();
