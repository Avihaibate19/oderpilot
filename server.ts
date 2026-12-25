import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import path from 'node:path';
import fs from 'node:fs';
import { createServer as createViteServer } from 'vite';
import {
  getRoleRedirectPath,
  initializeDatabase,
  logAuthEvent,
  sqlite,
  type DbUser,
  type UserRole,
} from './src/server/db.ts';
import {
  checkLoginRateLimit,
  clearFailedLogins,
  clearSessionCookie,
  csrfProtection,
  generateOpaqueToken,
  getClientIp,
  hashPassword,
  hashToken,
  isValidEmail,
  normalizeEmail,
  recordFailedLogin,
  SESSION_COOKIE_NAME,
  setSessionCookie,
  timingSafeStringEqual,
  validatePasswordStrength,
  verifyPassword,
} from './src/server/security.ts';
import {
  isFirebaseConfigured,
  SUPER_ADMIN_OWNER_EMAIL,
  verifyFirebaseIdToken,
} from './src/server/firebaseAdmin.ts';
import {
  INITIAL_INVOICES,
  PLATFORM_MONTHLY_GROWTH,
  REVENUE_SERIES_BY_TENANT,
  SUBSCRIPTION_PLANS,
} from './src/data/sampleData.ts';
import {
  correlationIdMiddleware,
  encryptSecret,
  logOrderAudit,
  sendApiError,
  validateOutboundWebhookUrl,
  type RawBodyRequest,
} from './src/server/integrationUtils.ts';
import {
  ALL_INTEGRATION_SCOPES,
  generateApiCredentialMaterial,
  type IntegrationScope,
} from './src/server/integrationAuth.ts';
import { integrationRouter } from './src/server/integrationRoutes.ts';
import { webhookRouter } from './src/server/webhookRoutes.ts';
import {
  commitReservationInTx,
  releaseExpiredReservations,
  releaseReservationInTx,
  reserveStockInTx,
} from './src/server/inventoryService.ts';
import { enqueueSignedEvent, type OutboundEventType } from './src/server/eventDispatcher.ts';

initializeDatabase();

// Periodically expire stale pending reservations (every 60s)
const reservationSweepTimer = setInterval(() => {
  releaseExpiredReservations();
}, 60_000);
if (typeof reservationSweepTimer.unref === 'function') reservationSweepTimer.unref();

const app = express();
app.set('trust proxy', 1);
app.use(correlationIdMiddleware);
app.use(
  express.json({
    limit: '4mb',
    verify: (req: RawBodyRequest, _res, buf) => {
      req.rawBody = buf;
    },
  })
);
app.use(cookieParser());
app.use('/api', csrfProtection);

// Mount AI Integration APIs (API key + HMAC auth) and External Webhooks (Meta / Razorpay signature auth)
app.use('/api/integrations/v1', integrationRouter);
app.use('/api/webhooks', webhookRouter);

interface AuthenticatedRequest extends Request {
  authUser?: DbUser;
  sessionTokenHash?: string;
}

const isSmtpConfigured = Boolean(
  process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS
);
const isProduction = process.env.NODE_ENV === 'production';

function sanitizeUser(user: DbUser) {
  return {
    id: user.id,
    tenantId: user.tenant_id,
    fullName: user.full_name,
    email: user.email,
    phone: user.phone,
    role: user.role,
    emailVerified: Boolean(user.email_verified),
    status: user.status,
    redirectTo: getRoleRedirectPath(user.role),
  };
}

function createSessionForUser(
  req: Request,
  res: Response,
  user: DbUser,
  rememberMe: boolean
): string {
  const rawToken = generateOpaqueToken(32);
  const tokenHash = hashToken(rawToken);
  const ttlMs = rememberMe ? 30 * 24 * 60 * 60 * 1000 : 12 * 60 * 60 * 1000;
  const expiresAt = Date.now() + ttlMs;
  const sessionId = `sess_${Date.now()}_${generateOpaqueToken(6)}`;

  sqlite
    .prepare(
      `INSERT INTO sessions (id, user_id, token_hash, remember_me, expires_at, ip_address, user_agent, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      sessionId,
      user.id,
      tokenHash,
      rememberMe ? 1 : 0,
      expiresAt,
      getClientIp(req),
      String(req.headers['user-agent'] || '').slice(0, 250),
      new Date().toISOString()
    );

  setSessionCookie(req, res, rawToken, rememberMe);
  return rawToken;
}

function extractSessionToken(req: Request): string | null {
  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (typeof cookieToken === 'string' && cookieToken.length > 0) {
    return cookieToken;
  }
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice('Bearer '.length).trim();
  }
  return null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const rawToken = extractSessionToken(req);
  if (!rawToken) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }

  const tokenHash = hashToken(rawToken);
  const session = sqlite
    .prepare(
      `SELECT s.id, s.user_id, s.expires_at, u.*
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as (DbUser & { expires_at: number }) | undefined;

  if (!session) {
    clearSessionCookie(req, res);
    res.status(401).json({ error: 'Session is invalid or has been signed out.' });
    return;
  }

  if (Date.now() > session.expires_at) {
    sqlite.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    clearSessionCookie(req, res);
    res.status(401).json({ error: 'Your session expired. Please sign in again.' });
    return;
  }

  if (session.status === 'Suspended') {
    res.status(403).json({ error: 'Your account has been suspended. Contact support.' });
    return;
  }

  if (session.tenant_id) {
    const tenant = sqlite
      .prepare('SELECT status FROM tenants WHERE id = ?')
      .get(session.tenant_id) as { status: string } | undefined;
    if (tenant?.status === 'Suspended') {
      res.status(403).json({ error: 'This business workspace is currently suspended.' });
      return;
    }
  }

  req.authUser = session;
  req.sessionTokenHash = tokenHash;
  next();
}

function requireRole(...allowedRoles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.authUser) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (!allowedRoles.includes(req.authUser.role)) {
      res.status(403).json({
        error: 'Access denied. Your role is not authorized for this resource.',
        requiredRoles: allowedRoles,
        currentRole: req.authUser.role,
        redirectTo: getRoleRedirectPath(req.authUser.role),
      });
      return;
    }
    next();
  };
}

function getDefaultCategoriesForType(businessType: string): string[] {
  switch (businessType) {
    case 'Restaurant':
      return ['Main Course', 'Starters', 'Breads', 'Beverages'];
    case 'Retail':
    case 'Retail Shop':
      return ['Essentials', 'Pantry', 'Featured', 'Bundles'];
    case 'Wholesale':
    case 'Wholesaler':
      return ['Bulk Packs', 'Case Lots', 'Seasonal', 'Private Label'];
    default:
      return ['General', 'Featured', 'Standard'];
  }
}

function mapBusinessType(raw: string): 'Restaurant' | 'Retail Shop' | 'Wholesaler' {
  if (raw === 'Restaurant') return 'Restaurant';
  if (raw === 'Wholesale' || raw === 'Wholesaler') return 'Wholesaler';
  return 'Retail Shop';
}

function formatTenantRow(row: Record<string, unknown>) {
  return {
    id: String(row.id),
    name: String(row.name),
    businessType: row.business_type as 'Restaurant' | 'Retail Shop' | 'Wholesaler',
    city: String(row.city),
    ownerName: String(row.owner_name),
    ownerEmail: String(row.owner_email),
    ownerAvatar: row.owner_avatar ? String(row.owner_avatar) : undefined,
    currency: 'INR' as const,
    planId: String(row.plan_id) as 'starter' | 'professional' | 'enterprise',
    status: String(row.status) as 'Active' | 'Trial' | 'Suspended',
    whatsappDisplayNumber: String(row.whatsapp_display_number),
    whatsappConnected: false,
    geminiConnected: false,
    razorpayConnected: false,
    createdAt: String(row.created_at),
    subscriptionRenewsAt: String(row.subscription_renews_at),
    categories: JSON.parse(String(row.categories_json || '[]')),
    usage: JSON.parse(String(row.usage_json || '{}')),
  };
}

// =========================
// AUTHENTICATION ROUTES
// =========================

app.get('/api/auth/bootstrap-status', (_req, res) => {
  const existingSuperAdmin = sqlite
    .prepare("SELECT id FROM users WHERE role = 'super_admin' LIMIT 1")
    .get();
  const hasEnvPasscode = Boolean(process.env.SUPER_ADMIN_BOOTSTRAP_PASSCODE?.trim());

  res.json({
    superAdminClaimed: Boolean(existingSuperAdmin) || hasEnvPasscode,
    googleAuthConfigured: isFirebaseConfigured,
    smtpConfigured: isSmtpConfigured,
    ownerEmailHint: SUPER_ADMIN_OWNER_EMAIL,
  });
});

// One-time secure Super Admin claim (locks permanently once claimed or when env passcode is set)
app.post('/api/auth/bootstrap-superadmin', (req, res) => {
  const ip = getClientIp(req);
  const existingSuperAdmin = sqlite
    .prepare("SELECT id FROM users WHERE role = 'super_admin' LIMIT 1")
    .get();
  const hasEnvPasscode = Boolean(process.env.SUPER_ADMIN_BOOTSTRAP_PASSCODE?.trim());

  if (existingSuperAdmin || hasEnvPasscode) {
    res.status(403).json({
      error: 'Super Admin setup is already locked. Please sign in normally.',
    });
    return;
  }

  const { fullName, email, password, confirmPassword } = req.body ?? {};
  if (!fullName || typeof fullName !== 'string' || fullName.trim().length < 2) {
    res.status(400).json({ error: 'Full name is required.' });
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'A valid email address is required.' });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({ error: 'Passwords do not match.' });
    return;
  }
  const pwErr = validatePasswordStrength(password);
  if (pwErr) {
    res.status(400).json({ error: pwErr });
    return;
  }

  const normalized = normalizeEmail(email);
  const duplicate = sqlite.prepare('SELECT id FROM users WHERE email = ?').get(normalized);
  if (duplicate) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const now = new Date().toISOString();
  const userId = `usr_sa_${generateOpaqueToken(6)}`;
  const passwordHash = hashPassword(password);

  sqlite
    .prepare(
      `INSERT INTO users (id, tenant_id, full_name, email, phone, password_hash, role, email_verified, status, created_at, updated_at)
       VALUES (?, NULL, ?, ?, '', ?, 'super_admin', 1, 'Active', ?, ?)`
    )
    .run(userId, fullName.trim(), normalized, passwordHash, now, now);

  const created = sqlite.prepare('SELECT * FROM users WHERE id = ?').get(userId) as unknown as DbUser;
  const sessionToken = createSessionForUser(req, res, created, true);
  logAuthEvent(userId, normalized, 'SUPER_ADMIN_BOOTSTRAPPED', ip, 'First-run Super Admin claimed');

  res.status(201).json({
    user: sanitizeUser(created),
    redirectTo: getRoleRedirectPath(created.role),
    sessionToken,
  });
});

// Public Business Admin Registration ONLY (never allows event_admin or super_admin)
app.post('/api/auth/signup', (req, res) => {
  const ip = getClientIp(req);
  const {
    fullName,
    businessName,
    email,
    phone,
    password,
    confirmPassword,
    businessType,
    termsAccepted,
    role: attemptedRole,
  } = req.body ?? {};

  // Explicitly block unauthorized role escalation attempts
  if (attemptedRole && attemptedRole !== 'business_admin') {
    logAuthEvent(
      null,
      String(email || 'unknown'),
      'ROLE_ESCALATION_BLOCKED',
      ip,
      `Blocked signup attempt requesting role "${attemptedRole}"`
    );
    res.status(403).json({
      error:
        'Public signup only creates Business Admin accounts. Event Admin accounts must be provisioned by an authorized Super Admin.',
    });
    return;
  }

  if (!fullName || typeof fullName !== 'string' || fullName.trim().length < 2) {
    res.status(400).json({ error: 'Please enter your full name.' });
    return;
  }
  if (!businessName || typeof businessName !== 'string' || businessName.trim().length < 2) {
    res.status(400).json({ error: 'Please enter your business name.' });
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'Please enter a valid business email address.' });
    return;
  }
  if (!phone || typeof phone !== 'string' || phone.trim().length < 7) {
    res.status(400).json({ error: 'Please enter a valid phone number.' });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({ error: 'Password and confirm password do not match.' });
    return;
  }
  const pwError = validatePasswordStrength(password);
  if (pwError) {
    res.status(400).json({ error: pwError });
    return;
  }
  if (termsAccepted !== true) {
    res.status(400).json({ error: 'You must accept the Terms of Service and Privacy Policy.' });
    return;
  }

  const normalized = normalizeEmail(email);
  const existing = sqlite.prepare('SELECT id FROM users WHERE email = ?').get(normalized);
  if (existing) {
    res.status(409).json({
      error: 'An account with this business email is already registered. Please sign in instead.',
    });
    return;
  }

  const now = new Date().toISOString();
  const tenantId = `tenant_${Date.now().toString(36)}_${generateOpaqueToken(3)}`;
  const userId = `usr_${Date.now().toString(36)}_${generateOpaqueToken(4)}`;
  const passwordHash = hashPassword(password);
  const mappedType = mapBusinessType(String(businessType || 'Retail'));
  const categories = getDefaultCategoriesForType(String(businessType || 'Retail'));
  const starterPlan = SUBSCRIPTION_PLANS[0];
  const renewDate = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);

  const rawVerifyToken = generateOpaqueToken(32);
  const verifyTokenHash = hashToken(rawVerifyToken);
  const verifyExpires = Date.now() + 24 * 60 * 60 * 1000;

  try {
    sqlite.exec('BEGIN');
    sqlite
      .prepare(
        `INSERT INTO tenants (
          id, name, business_type, city, owner_name, owner_email, owner_avatar,
          currency, plan_id, status, whatsapp_display_number, created_at,
          subscription_renews_at, categories_json, usage_json
        ) VALUES (?, ?, ?, ?, ?, ?, NULL, 'INR', 'starter', 'Active', ?, ?, ?, ?, ?)`
      )
      .run(
        tenantId,
        businessName.trim(),
        mappedType,
        'India',
        fullName.trim(),
        normalized,
        phone.trim(),
        now.slice(0, 10),
        renewDate,
        JSON.stringify(categories),
        JSON.stringify({
          aiMessagesUsed: 0,
          aiMessagesLimit: starterPlan.limits.aiMessagesPerMonth,
          whatsappConversationsUsed: 0,
          whatsappConversationsLimit: starterPlan.limits.whatsappConversationsPerMonth,
          ordersThisMonth: 0,
          ordersLimit: starterPlan.limits.ordersPerMonth,
        })
      );

    sqlite
      .prepare(
        `INSERT INTO users (
          id, tenant_id, full_name, email, phone, password_hash, role,
          email_verified, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'business_admin', 0, 'Active', ?, ?)`
      )
      .run(userId, tenantId, fullName.trim(), normalized, phone.trim(), passwordHash, now, now);

    sqlite
      .prepare(
        `INSERT INTO verification_tokens (id, user_id, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(`vt_${generateOpaqueToken(6)}`, userId, verifyTokenHash, verifyExpires, now);

    sqlite.exec('COMMIT');
  } catch (err) {
    sqlite.exec('ROLLBACK');
    console.error('Signup transaction failed:', err);
    res.status(500).json({ error: 'Unable to create account right now. Please try again.' });
    return;
  }

  logAuthEvent(userId, normalized, 'BUSINESS_ADMIN_SIGNUP', ip, `Tenant ${tenantId} created`);

  res.status(201).json({
    message:
      'Account created! Please verify your email address before signing in to your business dashboard.',
    requiresEmailVerification: true,
    email: normalized,
    tenantId,
    smtpConfigured: isSmtpConfigured,
    // When SMTP email delivery is not configured yet, return preview token so verification works end-to-end
    ...(isSmtpConfigured
      ? {}
      : {
          previewVerificationToken: rawVerifyToken,
          previewNotice:
            'SMTP email delivery is not configured yet (set SMTP_HOST, SMTP_USER, SMTP_PASS). Use the verification button below to complete email verification.',
        }),
  });
});

app.post('/api/auth/verify-email', (req, res) => {
  const { token } = req.body ?? {};
  if (!token || typeof token !== 'string') {
    res.status(400).json({ error: 'Verification token is required.' });
    return;
  }

  const tokenHash = hashToken(token.trim());
  const record = sqlite
    .prepare(
      `SELECT vt.id, vt.user_id, vt.expires_at, vt.used_at, u.email
       FROM verification_tokens vt
       JOIN users u ON u.id = vt.user_id
       WHERE vt.token_hash = ?`
    )
    .get(tokenHash) as
    | { id: string; user_id: string; expires_at: number; used_at: string | null; email: string }
    | undefined;

  if (!record || record.used_at || Date.now() > record.expires_at) {
    res.status(400).json({ error: 'This verification link is invalid or has expired.' });
    return;
  }

  const now = new Date().toISOString();
  try {
    sqlite.exec('BEGIN');
    sqlite
      .prepare('UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?')
      .run(now, record.user_id);
    sqlite.prepare('UPDATE verification_tokens SET used_at = ? WHERE id = ?').run(now, record.id);
    sqlite.exec('COMMIT');
  } catch (err) {
    sqlite.exec('ROLLBACK');
    console.error('Email verification transaction failed:', err);
    res.status(500).json({ error: 'Unable to verify email right now. Please try again.' });
    return;
  }

  logAuthEvent(record.user_id, record.email, 'EMAIL_VERIFIED', getClientIp(req), 'Email verified');
  res.json({ message: 'Email verified successfully. You can now sign in.' });
});

app.post('/api/auth/resend-verification', (req, res) => {
  const { email } = req.body ?? {};
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'Please provide a valid email address.' });
    return;
  }

  const normalized = normalizeEmail(email);
  const user = sqlite.prepare('SELECT * FROM users WHERE email = ?').get(normalized) as
    | DbUser
    | undefined;

  if (!user || user.email_verified) {
    res.json({
      message: 'If your account exists and is unverified, a verification link has been issued.',
    });
    return;
  }

  const rawToken = generateOpaqueToken(32);
  const tokenHash = hashToken(rawToken);
  const now = new Date().toISOString();

  sqlite
    .prepare(
      `INSERT INTO verification_tokens (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    )
    .run(`vt_${generateOpaqueToken(6)}`, user.id, tokenHash, Date.now() + 24 * 60 * 60 * 1000, now);

  res.json({
    message: 'A new email verification token has been generated.',
    smtpConfigured: isSmtpConfigured,
    ...(isSmtpConfigured ? {} : { previewVerificationToken: rawToken }),
  });
});

app.post('/api/auth/login', (req, res) => {
  const ip = getClientIp(req);
  const { email, password, rememberMe } = req.body ?? {};

  if (!isValidEmail(email) || typeof password !== 'string' || !password) {
    res.status(400).json({ error: 'Please enter both your email address and password.' });
    return;
  }

  const normalized = normalizeEmail(email);
  const rateKey = `${ip}:${normalized}`;
  const rateCheck = checkLoginRateLimit(rateKey);
  if (!rateCheck.allowed) {
    res.setHeader('Retry-After', String(rateCheck.retryAfterSeconds));
    res.status(429).json({
      error: `Too many failed login attempts. Try again in ${Math.ceil(rateCheck.retryAfterSeconds / 60)} minute(s).`,
      retryAfterSeconds: rateCheck.retryAfterSeconds,
    });
    return;
  }

  // Optional env-configured Super Admin passcode override for owner email
  const envPasscode = process.env.SUPER_ADMIN_BOOTSTRAP_PASSCODE?.trim();
  if (
    envPasscode &&
    normalized === SUPER_ADMIN_OWNER_EMAIL.toLowerCase() &&
    timingSafeStringEqual(password, envPasscode)
  ) {
    let owner = sqlite.prepare('SELECT * FROM users WHERE email = ?').get(normalized) as
      | DbUser
      | undefined;
    if (!owner) {
      const now = new Date().toISOString();
      const id = `usr_sa_${generateOpaqueToken(6)}`;
      sqlite
        .prepare(
          `INSERT INTO users (id, tenant_id, full_name, email, phone, password_hash, role, email_verified, status, created_at, updated_at)
           VALUES (?, NULL, 'Platform Owner', ?, '', NULL, 'super_admin', 1, 'Active', ?, ?)`
        )
        .run(id, normalized, now, now);
      owner = sqlite.prepare('SELECT * FROM users WHERE id = ?').get(id) as unknown as DbUser;
    }
    clearFailedLogins(rateKey);
    const sessionToken = createSessionForUser(req, res, owner, Boolean(rememberMe));
    logAuthEvent(owner.id, normalized, 'LOGIN_SUCCESS', ip, 'Super Admin env passcode login');
    res.json({ user: sanitizeUser(owner), redirectTo: getRoleRedirectPath(owner.role), sessionToken });
    return;
  }

  const user = sqlite.prepare('SELECT * FROM users WHERE email = ?').get(normalized) as
    | DbUser
    | undefined;

  if (!user || !user.password_hash || !verifyPassword(password, user.password_hash)) {
    recordFailedLogin(rateKey);
    logAuthEvent(user?.id ?? null, normalized, 'LOGIN_FAILED', ip, 'Invalid credentials');
    res.status(401).json({ error: 'Invalid email address or password.' });
    return;
  }

  if (!user.email_verified) {
    res.status(403).json({
      error: 'Please verify your email address before signing in.',
      code: 'EMAIL_NOT_VERIFIED',
      email: user.email,
    });
    return;
  }

  if (user.status === 'Suspended') {
    res.status(403).json({ error: 'Your account has been suspended. Contact an administrator.' });
    return;
  }

  if (user.tenant_id) {
    const tenant = sqlite
      .prepare('SELECT status FROM tenants WHERE id = ?')
      .get(user.tenant_id) as { status: string } | undefined;
    if (tenant?.status === 'Suspended') {
      res.status(403).json({ error: 'Your business workspace is suspended. Contact billing support.' });
      return;
    }
  }

  clearFailedLogins(rateKey);
  const sessionToken = createSessionForUser(req, res, user, Boolean(rememberMe));
  logAuthEvent(user.id, normalized, 'LOGIN_SUCCESS', ip, `Role ${user.role}`);

  res.json({
    user: sanitizeUser(user),
    redirectTo: getRoleRedirectPath(user.role),
    sessionToken,
  });
});

// Google Sign-In verified cryptographically via Firebase Admin verifyIdToken (zero IAM required)
app.post('/api/auth/google', async (req, res) => {
  const ip = getClientIp(req);
  const { idToken, rememberMe } = req.body ?? {};
  if (!idToken || typeof idToken !== 'string') {
    res.status(400).json({ error: 'Missing Google ID token.' });
    return;
  }

  try {
    const decoded = await verifyFirebaseIdToken(idToken);
    if (!decoded.email || !decoded.email_verified) {
      res.status(403).json({ error: 'Google account must have a verified email address.' });
      return;
    }

    const normalized = normalizeEmail(decoded.email);
    let user = sqlite.prepare('SELECT * FROM users WHERE email = ?').get(normalized) as
      | DbUser
      | undefined;

    const now = new Date().toISOString();

    if (!user) {
      const isOwner = normalized === SUPER_ADMIN_OWNER_EMAIL.toLowerCase();
      const userId = `usr_g_${generateOpaqueToken(6)}`;
      const fullName = decoded.name || normalized.split('@')[0];

      if (isOwner) {
        sqlite
          .prepare(
            `INSERT INTO users (id, tenant_id, full_name, email, phone, password_hash, role, email_verified, firebase_uid, status, created_at, updated_at)
             VALUES (?, NULL, ?, ?, '', NULL, 'super_admin', 1, ?, 'Active', ?, ?)`
          )
          .run(userId, fullName, normalized, decoded.uid, now, now);
      } else {
        const tenantId = `tenant_${Date.now().toString(36)}_${generateOpaqueToken(3)}`;
        const starterPlan = SUBSCRIPTION_PLANS[0];
        const renewDate = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
          .toISOString()
          .slice(0, 10);

        try {
          sqlite.exec('BEGIN');
          sqlite
            .prepare(
              `INSERT INTO tenants (
                id, name, business_type, city, owner_name, owner_email, owner_avatar,
                currency, plan_id, status, whatsapp_display_number, created_at,
                subscription_renews_at, categories_json, usage_json
              ) VALUES (?, ?, 'Retail Shop', 'India', ?, ?, ?, 'INR', 'starter', 'Active', 'Not Connected', ?, ?, ?, ?)`
            )
            .run(
              tenantId,
              `${fullName}'s Business`,
              fullName,
              normalized,
              decoded.picture ?? null,
              now.slice(0, 10),
              renewDate,
              JSON.stringify(['Featured', 'General']),
              JSON.stringify({
                aiMessagesUsed: 0,
                aiMessagesLimit: starterPlan.limits.aiMessagesPerMonth,
                whatsappConversationsUsed: 0,
                whatsappConversationsLimit: starterPlan.limits.whatsappConversationsPerMonth,
                ordersThisMonth: 0,
                ordersLimit: starterPlan.limits.ordersPerMonth,
              })
            );

          sqlite
            .prepare(
              `INSERT INTO users (id, tenant_id, full_name, email, phone, password_hash, role, email_verified, firebase_uid, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, '', NULL, 'business_admin', 1, ?, 'Active', ?, ?)`
            )
            .run(userId, tenantId, fullName, normalized, decoded.uid, now, now);
          sqlite.exec('COMMIT');
        } catch (txErr) {
          sqlite.exec('ROLLBACK');
          throw txErr;
        }
      }

      user = sqlite.prepare('SELECT * FROM users WHERE id = ?').get(userId) as unknown as DbUser;
    } else if (!user.firebase_uid || !user.email_verified) {
      sqlite
        .prepare('UPDATE users SET firebase_uid = ?, email_verified = 1, updated_at = ? WHERE id = ?')
        .run(decoded.uid, now, user.id);
      user = sqlite.prepare('SELECT * FROM users WHERE id = ?').get(user.id) as unknown as DbUser;
    }

    if (user.status === 'Suspended') {
      res.status(403).json({ error: 'Your account has been suspended.' });
      return;
    }

    if (user.tenant_id) {
      const tenant = sqlite
        .prepare('SELECT status FROM tenants WHERE id = ?')
        .get(user.tenant_id) as { status: string } | undefined;
      if (tenant?.status === 'Suspended') {
        res.status(403).json({ error: 'Your business workspace is suspended. Contact billing support.' });
        return;
      }
    }

    const sessionToken = createSessionForUser(req, res, user, rememberMe !== false);
    logAuthEvent(user.id, normalized, 'GOOGLE_LOGIN_SUCCESS', ip, `Role ${user.role}`);
    res.json({
      user: sanitizeUser(user),
      redirectTo: getRoleRedirectPath(user.role),
      sessionToken,
    });
  } catch (err) {
    console.error('Google token verification failed:', err);
    res.status(401).json({ error: 'Unable to verify Google sign-in token. Please try again.' });
  }
});

app.post('/api/auth/forgot-password', (req, res) => {
  const { email } = req.body ?? {};
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }

  const normalized = normalizeEmail(email);
  const user = sqlite.prepare('SELECT * FROM users WHERE email = ?').get(normalized) as
    | DbUser
    | undefined;

  let previewResetToken: string | undefined;
  if (user && user.status === 'Active') {
    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashToken(rawToken);
    const expiresAt = Date.now() + 30 * 60 * 1000; // 30 mins
    sqlite
      .prepare(
        `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(`prt_${generateOpaqueToken(6)}`, user.id, tokenHash, expiresAt, new Date().toISOString());

    logAuthEvent(user.id, normalized, 'PASSWORD_RESET_REQUESTED', getClientIp(req), 'Reset issued');
    if (!isSmtpConfigured) {
      previewResetToken = rawToken;
    }
  }

  res.json({
    message:
      'If an account exists for that email address, password reset instructions have been issued.',
    smtpConfigured: isSmtpConfigured,
    ...(previewResetToken
      ? {
          previewResetToken,
          previewNotice:
            'SMTP delivery is not configured yet. Use this preview reset token to test setting a new password.',
        }
      : {}),
  });
});

app.post('/api/auth/reset-password', (req, res) => {
  const { token, newPassword, confirmPassword } = req.body ?? {};
  if (!token || typeof token !== 'string') {
    res.status(400).json({ error: 'Reset token is required.' });
    return;
  }
  if (newPassword !== confirmPassword) {
    res.status(400).json({ error: 'New password and confirmation do not match.' });
    return;
  }
  const pwErr = validatePasswordStrength(newPassword);
  if (pwErr) {
    res.status(400).json({ error: pwErr });
    return;
  }

  const tokenHash = hashToken(token.trim());
  const record = sqlite
    .prepare(
      `SELECT prt.id, prt.user_id, prt.expires_at, prt.used_at, u.email
       FROM password_reset_tokens prt
       JOIN users u ON u.id = prt.user_id
       WHERE prt.token_hash = ?`
    )
    .get(tokenHash) as
    | { id: string; user_id: string; expires_at: number; used_at: string | null; email: string }
    | undefined;

  if (!record || record.used_at || Date.now() > record.expires_at) {
    res.status(400).json({ error: 'This password reset link is invalid or has expired.' });
    return;
  }

  const now = new Date().toISOString();
  const nextHash = hashPassword(newPassword);

  try {
    sqlite.exec('BEGIN');
    sqlite
      .prepare('UPDATE users SET password_hash = ?, email_verified = 1, updated_at = ? WHERE id = ?')
      .run(nextHash, now, record.user_id);
    sqlite.prepare('UPDATE password_reset_tokens SET used_at = ? WHERE id = ?').run(now, record.id);
    // Revoke all existing sessions for security
    sqlite.prepare('DELETE FROM sessions WHERE user_id = ?').run(record.user_id);
    sqlite.exec('COMMIT');
  } catch (err) {
    sqlite.exec('ROLLBACK');
    console.error('Password reset transaction failed:', err);
    res.status(500).json({ error: 'Unable to update password right now. Please try again.' });
    return;
  }

  logAuthEvent(record.user_id, record.email, 'PASSWORD_RESET_COMPLETED', getClientIp(req), 'Sessions revoked');
  res.json({ message: 'Password updated successfully. Please sign in with your new password.' });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  let tenant = null;
  if (user.tenant_id) {
    const row = sqlite.prepare('SELECT * FROM tenants WHERE id = ?').get(user.tenant_id) as
      | Record<string, unknown>
      | undefined;
    if (row) tenant = formatTenantRow(row);
  }
  res.json({
    user: sanitizeUser(user),
    tenant,
    redirectTo: getRoleRedirectPath(user.role),
  });
});

app.post('/api/auth/logout', (req: AuthenticatedRequest, res) => {
  const rawToken = extractSessionToken(req);
  if (rawToken) {
    sqlite.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(rawToken));
  }
  clearSessionCookie(req, res);
  res.json({ message: 'Signed out cleanly.' });
});

// Explicitly block unauthorized self-role changes
app.patch('/api/auth/role', requireAuth, (req: AuthenticatedRequest, res) => {
  logAuthEvent(
    req.authUser!.id,
    req.authUser!.email,
    'SELF_ROLE_CHANGE_BLOCKED',
    getClientIp(req),
    'Blocked direct role modification attempt'
  );
  res.status(403).json({ error: 'Role changes are forbidden via self-service endpoints.' });
});

// =========================
// TENANT-ISOLATED BUSINESS ADMIN ROUTES
// =========================

function resolveActiveTenantId(req: AuthenticatedRequest): string | null {
  const user = req.authUser!;
  // Business Admin is strictly locked to their own tenant_id from session DB (NEVER trust client tenantId!)
  if (user.role === 'business_admin') {
    return user.tenant_id;
  }
  // Super Admin inspecting a tenant workspace explicitly
  if (user.role === 'super_admin') {
    const requested = typeof req.query.inspectTenantId === 'string' ? req.query.inspectTenantId : null;
    if (requested) return requested;
    const first = sqlite.prepare('SELECT id FROM tenants LIMIT 1').get() as { id: string } | undefined;
    return first?.id ?? null;
  }
  return null;
}

app.get(
  '/api/tenant/workspace',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(404).json({ error: 'No tenant workspace linked to this account.' });
      return;
    }

    const tenantRow = sqlite.prepare('SELECT * FROM tenants WHERE id = ?').get(tenantId) as
      | Record<string, unknown>
      | undefined;
    if (!tenantRow) {
      res.status(404).json({ error: 'Tenant workspace not found.' });
      return;
    }

    const productsRows = sqlite
      .prepare('SELECT * FROM products WHERE tenant_id = ? ORDER BY rowid DESC')
      .all(tenantId) as Record<string, unknown>[];
    const ordersRows = sqlite
      .prepare('SELECT * FROM orders WHERE tenant_id = ? ORDER BY rowid DESC')
      .all(tenantId) as Record<string, unknown>[];
    const customersRows = sqlite
      .prepare('SELECT * FROM customers WHERE tenant_id = ? ORDER BY total_spent DESC')
      .all(tenantId) as Record<string, unknown>[];
    const conversationsRows = sqlite
      .prepare('SELECT * FROM conversations WHERE tenant_id = ? ORDER BY rowid DESC')
      .all(tenantId) as Record<string, unknown>[];
    const staffRows = sqlite
      .prepare('SELECT * FROM tenant_staff WHERE tenant_id = ? ORDER BY created_at DESC')
      .all(tenantId) as Record<string, unknown>[];

    const tenant = formatTenantRow(tenantRow);
    const products = productsRows.map((p) => ({
      id: String(p.id),
      tenantId: String(p.tenant_id),
      sku: String(p.sku),
      name: String(p.name),
      category: String(p.category),
      description: String(p.description),
      price: Number(p.price),
      unit: String(p.unit),
      stock: Number(p.stock),
      lowStockThreshold: Number(p.low_stock_threshold),
      enabled: Boolean(p.enabled),
      imageUrl: p.image_url ? String(p.image_url) : undefined,
      accentTone: String(p.accent_tone) as 'emerald' | 'amber' | 'slate' | 'sky' | 'rose',
      totalSold: Number(p.total_sold),
      updatedAt: String(p.updated_at),
    }));

    const orders = ordersRows.map((o) => ({
      id: String(o.id),
      tenantId: String(o.tenant_id),
      customerId: String(o.customer_id),
      customerName: String(o.customer_name),
      customerPhone: String(o.customer_phone),
      deliveryAddress: String(o.delivery_address),
      items: JSON.parse(String(o.items_json)),
      subtotal: Number(o.subtotal),
      tax: Number(o.tax),
      totalAmount: Number(o.total_amount),
      paymentMethod: String(o.payment_method),
      paymentStatus: String(o.payment_status),
      razorpayRef: o.razorpay_ref ? String(o.razorpay_ref) : undefined,
      status: String(o.status),
      sourceLanguage: String(o.source_language),
      createdAt: String(o.created_at),
      updatedAt: String(o.updated_at),
      timeline: JSON.parse(String(o.timeline_json)),
    }));

    const customers = customersRows.map((c) => ({
      id: String(c.id),
      tenantId: String(c.tenant_id),
      name: String(c.name),
      phone: String(c.phone),
      preferredLanguage: String(c.preferred_language),
      totalOrders: Number(c.total_orders),
      totalSpent: Number(c.total_spent),
      lastOrderAt: String(c.last_order_at),
      address: String(c.address),
    }));

    const conversations = conversationsRows.map((c) => ({
      id: String(c.id),
      tenantId: String(c.tenant_id),
      customerId: String(c.customer_id),
      customerName: String(c.customer_name),
      customerPhone: String(c.customer_phone),
      language: String(c.language),
      lastMessagePreview: String(c.last_message_preview),
      lastMessageAt: String(c.last_message_at),
      unreadCount: Number(c.unread_count),
      state: String(c.state),
      linkedOrderId: c.linked_order_id ? String(c.linked_order_id) : undefined,
      aiSummary: String(c.ai_summary),
      messages: JSON.parse(String(c.messages_json)),
    }));

    const staff = staffRows.map((s) => ({
      id: String(s.id),
      tenantId: String(s.tenant_id),
      fullName: String(s.full_name),
      email: String(s.email),
      staffRole: String(s.staff_role),
      status: String(s.status),
      createdAt: String(s.created_at),
    }));

    const revenueSeries =
      REVENUE_SERIES_BY_TENANT[tenantId] ?? [
        { day: 'Mon', revenue: 0, orders: 0 },
        { day: 'Tue', revenue: 0, orders: 0 },
        { day: 'Wed', revenue: 0, orders: 0 },
        { day: 'Thu', revenue: 0, orders: 0 },
        { day: 'Fri', revenue: 0, orders: 0 },
        { day: 'Sat', revenue: 0, orders: 0 },
        {
          day: 'Sun',
          revenue: orders
            .filter((o) => o.status !== 'Cancelled')
            .reduce((s, o) => s + o.totalAmount, 0),
          orders: orders.length,
        },
      ];

    const invoices = INITIAL_INVOICES.filter((i) => i.tenantId === tenantId);

    res.json({
      tenant,
      products,
      orders,
      customers,
      conversations,
      staff,
      revenueSeries,
      invoices,
    });
  }
);

app.post(
  '/api/tenant/products',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }

    const { sku, name, category, description, price, unit, stock, lowStockThreshold, enabled, imageUrl, accentTone } =
      req.body ?? {};
    if (!name || typeof name !== 'string' || Number(price) <= 0) {
      res.status(400).json({ error: 'Valid product name and positive price are required.' });
      return;
    }

    const id = `prod_${Date.now().toString(36)}_${generateOpaqueToken(3)}`;
    const now = 'Just now';

    sqlite
      .prepare(
        `INSERT INTO products (
          id, tenant_id, sku, name, category, description, price, unit, stock,
          low_stock_threshold, enabled, image_url, accent_tone, total_sold, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
      )
      .run(
        id,
        tenantId,
        String(sku || `SKU-${Date.now().toString().slice(-4)}`).slice(0, 64),
        name.trim().slice(0, 160),
        String(category || 'General').slice(0, 80),
        String(description || '').slice(0, 500),
        Number(price),
        String(unit || 'unit').slice(0, 32),
        Math.max(0, Math.floor(Number(stock) || 0)),
        Math.max(0, Math.floor(Number(lowStockThreshold) || 5)),
        enabled === false ? 0 : 1,
        typeof imageUrl === 'string' && !imageUrl.startsWith('javascript:') ? imageUrl : null,
        String(accentTone || 'emerald'),
        now
      );

    res.status(201).json({ id, tenantId });
  }
);

app.post(
  '/api/tenant/products/import',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }

    const rows = Array.isArray(req.body?.rows) ? req.body.rows : [];
    if (rows.length === 0 || rows.length > 200) {
      res.status(400).json({ error: 'Provide between 1 and 200 valid CSV rows.' });
      return;
    }

    const stmt = sqlite.prepare(
      `INSERT INTO products (
        id, tenant_id, sku, name, category, description, price, unit, stock,
        low_stock_threshold, enabled, image_url, accent_tone, total_sold, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, 'emerald', 0, 'Imported')`
    );

    sqlite.exec('BEGIN');
    let count = 0;
    for (const row of rows) {
      if (!row?.name || Number(row?.price) <= 0) continue;
      stmt.run(
        `prod_csv_${Date.now().toString(36)}_${generateOpaqueToken(3)}`,
        tenantId,
        String(row.sku || `SKU-${count + 1}`).slice(0, 64),
        String(row.name).slice(0, 160),
        String(row.category || 'General').slice(0, 80),
        String(row.description || '').slice(0, 500),
        Number(row.price),
        String(row.unit || 'unit').slice(0, 32),
        Math.max(0, Math.floor(Number(row.stock) || 0)),
        Math.max(0, Math.floor(Number(row.lowStockThreshold) || 5))
      );
      count++;
    }
    sqlite.exec('COMMIT');

    res.status(201).json({ importedCount: count });
  }
);

app.patch(
  '/api/tenant/products/:id',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }

    const existing = sqlite
      .prepare('SELECT * FROM products WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;

    if (!existing) {
      res.status(404).json({ error: 'Product not found in your tenant workspace.' });
      return;
    }

    const body = req.body ?? {};
    sqlite
      .prepare(
        `UPDATE products
         SET sku = ?, name = ?, category = ?, description = ?, price = ?, unit = ?,
             stock = ?, low_stock_threshold = ?, enabled = ?, image_url = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ?`
      )
      .run(
        body.sku !== undefined ? String(body.sku) : String(existing.sku),
        body.name !== undefined ? String(body.name) : String(existing.name),
        body.category !== undefined ? String(body.category) : String(existing.category),
        body.description !== undefined ? String(body.description) : String(existing.description),
        body.price !== undefined ? Math.max(1, Number(body.price)) : Number(existing.price),
        body.unit !== undefined ? String(body.unit) : String(existing.unit),
        body.stock !== undefined ? Math.max(0, Math.floor(Number(body.stock))) : Number(existing.stock),
        body.lowStockThreshold !== undefined
          ? Math.max(0, Math.floor(Number(body.lowStockThreshold)))
          : Number(existing.low_stock_threshold),
        body.enabled !== undefined ? (body.enabled ? 1 : 0) : Number(existing.enabled),
        body.imageUrl !== undefined ? body.imageUrl : existing.image_url,
        'Just now',
        req.params.id,
        tenantId
      );

    res.json({ updated: true });
  }
);

app.delete(
  '/api/tenant/products/:id',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const result = sqlite
      .prepare('DELETE FROM products WHERE id = ? AND tenant_id = ?')
      .run(req.params.id, tenantId);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Product not found in your tenant workspace.' });
      return;
    }
    res.json({ deleted: true });
  }
);

app.post(
  '/api/tenant/orders',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }

    const { customerName, customerPhone, deliveryAddress, paymentMethod, items, sourceLanguage } =
      req.body ?? {};
    if (!customerName || !Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: 'Customer name and at least one product item are required.' });
      return;
    }

    const validatedItems: Array<{
      productId: string;
      productName: string;
      sku: string;
      quantity: number;
      unitPrice: number;
    }> = [];

    for (const item of items) {
      const qty = Math.max(1, Math.floor(Number(item.quantity) || 0));
      const prod = sqlite
        .prepare('SELECT * FROM products WHERE id = ? AND tenant_id = ?')
        .get(String(item.productId), tenantId) as Record<string, unknown> | undefined;
      if (!prod || !prod.enabled) {
        res.status(400).json({ error: 'One or more products are unavailable in your catalogue.' });
        return;
      }
      if (Number(prod.stock) < qty) {
        res.status(400).json({
          error: `Insufficient stock for ${prod.name}. Available: ${prod.stock}.`,
        });
        return;
      }
      validatedItems.push({
        productId: String(prod.id),
        productName: String(prod.name),
        sku: String(prod.sku),
        quantity: qty,
        unitPrice: Number(prod.price),
      });
    }

    const subtotal = validatedItems.reduce((s, i) => s + i.quantity * i.unitPrice, 0);
    const tax = Math.round(subtotal * 0.05);
    const totalAmount = subtotal + tax;
    const orderId = `ORD-${tenantId.slice(-3).toUpperCase()}-${Math.floor(3000 + Math.random() * 6900)}`;
    const nowTime = new Date().toLocaleTimeString('en-IN', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
    const method = String(paymentMethod || 'Cash on Delivery');
    const paymentStatus = method === 'Cash on Delivery' ? 'COD Scheduled' : 'Pending';

    sqlite.exec('BEGIN');
    sqlite
      .prepare(
        `INSERT INTO orders (
          id, tenant_id, customer_id, customer_name, customer_phone, delivery_address,
          items_json, subtotal, tax, total_amount, payment_method, payment_status,
          razorpay_ref, status, source_language, created_at, updated_at, timeline_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'Pending', ?, ?, ?, ?)`
      )
      .run(
        orderId,
        tenantId,
        `cust_${Date.now()}`,
        String(customerName).trim(),
        String(customerPhone || '+91 98000 00000').trim(),
        String(deliveryAddress || 'Counter / Delivery').trim(),
        JSON.stringify(validatedItems),
        subtotal,
        tax,
        totalAmount,
        method,
        paymentStatus,
        String(sourceLanguage || 'English'),
        `Today, ${nowTime}`,
        `Today, ${nowTime}`,
        JSON.stringify([
          {
            status: 'Pending',
            timestamp: nowTime,
            actor: req.authUser!.full_name,
            note: 'Order created and stock validated on backend',
          },
        ])
      );

    for (const item of validatedItems) {
      sqlite
        .prepare(
          'UPDATE products SET stock = stock - ?, total_sold = total_sold + ? WHERE id = ? AND tenant_id = ?'
        )
        .run(item.quantity, item.quantity, item.productId, tenantId);
    }
    sqlite.exec('COMMIT');

    res.status(201).json({ id: orderId, totalAmount });
  }
);

app.patch(
  '/api/tenant/orders/:id/status',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }

    const order = sqlite
      .prepare('SELECT * FROM orders WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;

    if (!order) {
      res.status(404).json({ error: 'Order not found in your tenant workspace.' });
      return;
    }

    const { status, note } = req.body ?? {};
    const validStatuses = [
      'Pending',
      'Confirmed',
      'Preparing',
      'Ready',
      'Out for Delivery',
      'Delivered',
      'Cancelled',
    ];
    if (!validStatuses.includes(status)) {
      res.status(400).json({ error: 'Invalid order status.' });
      return;
    }

    const nowTime = new Date().toLocaleTimeString('en-IN', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
    const timeline = JSON.parse(String(order.timeline_json || '[]'));
    timeline.push({
      status,
      timestamp: nowTime,
      actor: req.authUser!.full_name,
      note: typeof note === 'string' ? note : undefined,
    });

    const nextPaymentStatus =
      status === 'Cancelled' && order.payment_status === 'Paid'
        ? 'Refunded'
        : String(order.payment_status);

    const previousStatus = String(order.status);
    const items = JSON.parse(String(order.items_json || '[]')) as Array<{
      productId: string;
      productName?: string;
      quantity: number;
    }>;

    try {
      sqlite.exec('BEGIN IMMEDIATE');

      // If transitioning Pending -> Confirmed/Preparing/Ready/Out for Delivery/Delivered, commit reservation
      if (previousStatus === 'Pending' && status !== 'Pending' && status !== 'Cancelled') {
        const commitRes = commitReservationInTx(tenantId, req.params.id, items);
        if (!commitRes.ok) {
          sqlite.exec('ROLLBACK');
          res.status(409).json({ error: commitRes.message });
          return;
        }
        sqlite
          .prepare(
            `UPDATE orders SET reservation_status = 'committed', approved_at = COALESCE(approved_at, ?), approved_by = COALESCE(approved_by, ?)
             WHERE id = ? AND tenant_id = ?`
          )
          .run(new Date().toISOString(), req.authUser!.full_name, req.params.id, tenantId);
      }

      sqlite
        .prepare(
          `UPDATE orders SET status = ?, payment_status = ?, updated_at = ?, timeline_json = ?
           WHERE id = ? AND tenant_id = ?`
        )
        .run(status, nextPaymentStatus, `Today, ${nowTime}`, JSON.stringify(timeline), req.params.id, tenantId);

      if (status === 'Cancelled' && previousStatus !== 'Cancelled') {
        const released = releaseReservationInTx(tenantId, req.params.id);
        if (released > 0) {
          sqlite
            .prepare("UPDATE orders SET reservation_status = 'released' WHERE id = ? AND tenant_id = ?")
            .run(req.params.id, tenantId);
        } else {
          // Order stock had already been permanently committed/deducted -> restock
          for (const item of items) {
            sqlite
              .prepare('UPDATE products SET stock = stock + ? WHERE id = ? AND tenant_id = ?')
              .run(item.quantity, item.productId, tenantId);
          }
        }
      }

      logOrderAudit({
        tenantId,
        orderId: req.params.id,
        action: `STATUS_${status.toUpperCase().replace(/\s+/g, '_')}`,
        actorType: 'owner',
        actorId: req.authUser!.id,
        correlationId: (req as RawBodyRequest).correlationId,
        detail: { previousStatus, nextStatus: status, note: typeof note === 'string' ? note : null },
      });

      sqlite.exec('COMMIT');
    } catch (err) {
      try {
        sqlite.exec('ROLLBACK');
      } catch {
        // ignore
      }
      console.error('Order status update failed:', err);
      res.status(500).json({ error: 'Unable to update order status.' });
      return;
    }

    const eventMap: Record<string, OutboundEventType | undefined> = {
      Confirmed: 'order.approved',
      Preparing: 'order.processing',
      Ready: 'order.processing',
      'Out for Delivery': 'order.dispatched',
      Delivered: 'order.delivered',
      Cancelled: 'order.cancelled',
    };
    const outboundEvent = eventMap[status];
    if (outboundEvent) {
      enqueueSignedEvent({
        tenantId,
        eventType: outboundEvent,
        correlationId: (req as RawBodyRequest).correlationId,
        data: {
          orderId: req.params.id,
          orderNumber: String(order.order_number || req.params.id),
          previousStatus,
          status,
          customerPhone: String(order.customer_phone),
          note: typeof note === 'string' ? note : undefined,
        },
      });
    }

    res.json({ updated: true, status });
  }
);

// Owner explicit Approve / Reject / Modify / Cancel-Request Resolution APIs
app.post(
  '/api/tenant/orders/:id/approve',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const order = sqlite
      .prepare('SELECT * FROM orders WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;
    if (!order) {
      res.status(404).json({ error: 'Order not found in your tenant workspace.' });
      return;
    }
    if (order.status !== 'Pending') {
      res.status(409).json({ error: `Only Pending orders can be approved. Current status: ${order.status}.` });
      return;
    }

    const items = JSON.parse(String(order.items_json || '[]')) as Array<{
      productId: string;
      productName?: string;
      quantity: number;
    }>;
    const nowIso = new Date().toISOString();
    const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 300) : 'Order approved by shop owner.';
    const timeline = JSON.parse(String(order.timeline_json || '[]'));
    timeline.push({ status: 'Confirmed', timestamp: nowIso, actor: req.authUser!.full_name, note });

    try {
      sqlite.exec('BEGIN IMMEDIATE');
      const commitRes = commitReservationInTx(tenantId, req.params.id, items);
      if (!commitRes.ok) {
        sqlite.exec('ROLLBACK');
        res.status(409).json({ error: commitRes.message });
        return;
      }
      sqlite
        .prepare(
          `UPDATE orders
           SET status = 'Confirmed', reservation_status = 'committed', approved_at = ?, approved_by = ?,
               updated_at = ?, timeline_json = ?
           WHERE id = ? AND tenant_id = ?`
        )
        .run(nowIso, req.authUser!.full_name, nowIso, JSON.stringify(timeline), req.params.id, tenantId);
      logOrderAudit({
        tenantId,
        orderId: req.params.id,
        action: 'ORDER_APPROVED',
        actorType: 'owner',
        actorId: req.authUser!.id,
        correlationId: (req as RawBodyRequest).correlationId,
        detail: { note },
      });
      sqlite.exec('COMMIT');
    } catch (err) {
      try { sqlite.exec('ROLLBACK'); } catch { /* ignore */ }
      console.error('Approve order failed:', err);
      res.status(500).json({ error: 'Unable to approve order.' });
      return;
    }

    enqueueSignedEvent({
      tenantId,
      eventType: 'order.approved',
      correlationId: (req as RawBodyRequest).correlationId,
      data: {
        orderId: req.params.id,
        orderNumber: String(order.order_number || req.params.id),
        status: 'Confirmed',
        totalAmount: Number(order.total_amount),
        customerPhone: String(order.customer_phone),
        note,
      },
    });

    res.json({ approved: true, status: 'Confirmed' });
  }
);

app.post(
  '/api/tenant/orders/:id/reject',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const order = sqlite
      .prepare('SELECT * FROM orders WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;
    if (!order) {
      res.status(404).json({ error: 'Order not found in your tenant workspace.' });
      return;
    }
    if (order.status !== 'Pending') {
      res.status(409).json({ error: `Only Pending orders can be rejected. Current status: ${order.status}.` });
      return;
    }

    const reason =
      typeof req.body?.reason === 'string' && req.body.reason.trim()
        ? req.body.reason.trim().slice(0, 300)
        : 'Rejected by shop owner.';
    const nowIso = new Date().toISOString();
    const timeline = JSON.parse(String(order.timeline_json || '[]'));
    timeline.push({ status: 'Cancelled', timestamp: nowIso, actor: req.authUser!.full_name, note: reason });

    try {
      sqlite.exec('BEGIN IMMEDIATE');
      const released = releaseReservationInTx(tenantId, req.params.id);
      if (released === 0 && order.reservation_status === 'none') {
        // Legacy webapp order had already deducted stock directly
        const items = JSON.parse(String(order.items_json || '[]')) as Array<{ productId: string; quantity: number }>;
        for (const item of items) {
          sqlite
            .prepare('UPDATE products SET stock = stock + ? WHERE id = ? AND tenant_id = ?')
            .run(item.quantity, item.productId, tenantId);
        }
      }
      sqlite
        .prepare(
          `UPDATE orders
           SET status = 'Cancelled', reservation_status = 'released', rejection_reason = ?,
               updated_at = ?, timeline_json = ?
           WHERE id = ? AND tenant_id = ?`
        )
        .run(reason, nowIso, JSON.stringify(timeline), req.params.id, tenantId);
      logOrderAudit({
        tenantId,
        orderId: req.params.id,
        action: 'ORDER_REJECTED',
        actorType: 'owner',
        actorId: req.authUser!.id,
        correlationId: (req as RawBodyRequest).correlationId,
        detail: { reason },
      });
      sqlite.exec('COMMIT');
    } catch (err) {
      try { sqlite.exec('ROLLBACK'); } catch { /* ignore */ }
      console.error('Reject order failed:', err);
      res.status(500).json({ error: 'Unable to reject order.' });
      return;
    }

    enqueueSignedEvent({
      tenantId,
      eventType: 'order.rejected',
      correlationId: (req as RawBodyRequest).correlationId,
      data: {
        orderId: req.params.id,
        orderNumber: String(order.order_number || req.params.id),
        status: 'Cancelled',
        customerPhone: String(order.customer_phone),
        reason,
      },
    });

    res.json({ rejected: true, status: 'Cancelled', reason });
  }
);

app.patch(
  '/api/tenant/orders/:id',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const order = sqlite
      .prepare('SELECT * FROM orders WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;
    if (!order) {
      res.status(404).json({ error: 'Order not found in your tenant workspace.' });
      return;
    }
    if (order.status === 'Delivered' || order.status === 'Cancelled') {
      res.status(409).json({ error: `Orders in "${order.status}" state cannot be modified.` });
      return;
    }

    const { items: rawItems, deliveryAddress, customerNotes } = req.body ?? {};
    const nowIso = new Date().toISOString();
    const nextAddress =
      typeof deliveryAddress === 'string' && deliveryAddress.trim()
        ? deliveryAddress.trim().slice(0, 400)
        : String(order.delivery_address);
    const nextNotes =
      typeof customerNotes === 'string'
        ? customerNotes.trim().slice(0, 500)
        : String(order.customer_notes || '');

    let nextItems = JSON.parse(String(order.items_json || '[]'));
    let subtotal = Number(order.subtotal);
    let tax = Number(order.tax);
    let totalAmount = Number(order.total_amount);

    try {
      sqlite.exec('BEGIN IMMEDIATE');

      if (Array.isArray(rawItems) && rawItems.length > 0) {
        if (order.status === 'Pending') {
          releaseReservationInTx(tenantId, req.params.id);
        }
        const validatedItems: Array<{
          productId: string;
          productName: string;
          sku: string;
          quantity: number;
          unit: string;
          unitPrice: number;
          lineTotal: number;
        }> = [];
        for (const item of rawItems) {
          const qty = Math.floor(Number(item?.quantity));
          if (!item?.productId || !Number.isInteger(qty) || qty <= 0) {
            sqlite.exec('ROLLBACK');
            res.status(400).json({ error: 'Invalid productId or quantity in order modification.' });
            return;
          }
          const prod = sqlite
            .prepare('SELECT * FROM products WHERE id = ? AND tenant_id = ?')
            .get(String(item.productId), tenantId) as Record<string, unknown> | undefined;
          if (!prod || !prod.enabled) {
            sqlite.exec('ROLLBACK');
            res.status(400).json({ error: `Product ${item.productId} is unavailable.` });
            return;
          }
          const unitPrice = Number(prod.price);
          validatedItems.push({
            productId: String(prod.id),
            productName: String(prod.name),
            sku: String(prod.sku),
            quantity: qty,
            unit: String(prod.unit || 'unit'),
            unitPrice,
            lineTotal: Math.round(unitPrice * qty * 100) / 100,
          });
        }
        if (order.status === 'Pending') {
          const rsv = reserveStockInTx(
            tenantId,
            req.params.id,
            validatedItems.map((i) => ({ productId: i.productId, quantity: i.quantity, productName: i.productName })),
            30
          );
          if (!rsv.ok) {
            sqlite.exec('ROLLBACK');
            res.status(409).json({ error: rsv.message });
            return;
          }
        }
        nextItems = validatedItems;
        const taxRate = Number(order.tax_rate ?? 0.05);
        subtotal = Math.round(validatedItems.reduce((s, i) => s + i.lineTotal, 0) * 100) / 100;
        tax = Math.round(subtotal * taxRate * 100) / 100;
        totalAmount = Math.round((subtotal + tax) * 100) / 100;
      }

      const timeline = JSON.parse(String(order.timeline_json || '[]'));
      timeline.push({
        status: String(order.status),
        timestamp: nowIso,
        actor: req.authUser!.full_name,
        note: 'Order details modified by shop owner.',
      });

      sqlite
        .prepare(
          `UPDATE orders
           SET items_json = ?, subtotal = ?, tax = ?, total_amount = ?,
               delivery_address = ?, customer_notes = ?, updated_at = ?, timeline_json = ?
           WHERE id = ? AND tenant_id = ?`
        )
        .run(
          JSON.stringify(nextItems),
          subtotal,
          tax,
          totalAmount,
          nextAddress,
          nextNotes,
          nowIso,
          JSON.stringify(timeline),
          req.params.id,
          tenantId
        );

      logOrderAudit({
        tenantId,
        orderId: req.params.id,
        action: 'ORDER_MODIFIED',
        actorType: 'owner',
        actorId: req.authUser!.id,
        correlationId: (req as RawBodyRequest).correlationId,
        detail: { subtotal, tax, totalAmount, deliveryAddress: nextAddress },
      });

      sqlite.exec('COMMIT');
    } catch (err) {
      try { sqlite.exec('ROLLBACK'); } catch { /* ignore */ }
      console.error('Modify order failed:', err);
      res.status(500).json({ error: 'Unable to modify order.' });
      return;
    }

    enqueueSignedEvent({
      tenantId,
      eventType: 'order.modified',
      correlationId: (req as RawBodyRequest).correlationId,
      data: {
        orderId: req.params.id,
        orderNumber: String(order.order_number || req.params.id),
        status: String(order.status),
        items: nextItems,
        subtotal,
        tax,
        totalAmount,
        deliveryAddress: nextAddress,
        customerPhone: String(order.customer_phone),
      },
    });

    res.json({ updated: true, subtotal, tax, totalAmount });
  }
);

app.post(
  '/api/tenant/orders/:id/cancel-request/resolve',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const { decision } = req.body ?? {};
    if (decision !== 'approve' && decision !== 'decline') {
      res.status(400).json({ error: 'decision must be "approve" or "decline".' });
      return;
    }

    const order = sqlite
      .prepare('SELECT * FROM orders WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }

    const nowIso = new Date().toISOString();
    if (decision === 'approve') {
      sqlite.exec('BEGIN IMMEDIATE');
      const released = releaseReservationInTx(tenantId, req.params.id);
      if (released === 0 && order.status !== 'Cancelled') {
        const items = JSON.parse(String(order.items_json || '[]')) as Array<{ productId: string; quantity: number }>;
        for (const item of items) {
          sqlite
            .prepare('UPDATE products SET stock = stock + ? WHERE id = ? AND tenant_id = ?')
            .run(item.quantity, item.productId, tenantId);
        }
      }
      sqlite
        .prepare(
          `UPDATE orders SET status = 'Cancelled', cancel_request_status = 'approved', reservation_status = 'released', updated_at = ?
           WHERE id = ? AND tenant_id = ?`
        )
        .run(nowIso, req.params.id, tenantId);
      sqlite.exec('COMMIT');

      enqueueSignedEvent({
        tenantId,
        eventType: 'order.cancelled',
        correlationId: (req as RawBodyRequest).correlationId,
        data: { orderId: req.params.id, reason: 'Owner approved customer cancellation request.' },
      });
      res.json({ resolved: true, status: 'Cancelled', cancelRequestStatus: 'approved' });
      return;
    }

    sqlite
      .prepare("UPDATE orders SET cancel_request_status = 'declined', updated_at = ? WHERE id = ? AND tenant_id = ?")
      .run(nowIso, req.params.id, tenantId);
    res.json({ resolved: true, status: String(order.status), cancelRequestStatus: 'declined' });
  }
);

// Owner Human Takeover & AI Resume controls on conversations
app.post(
  '/api/tenant/conversations/:id/handoff',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const reason =
      typeof req.body?.reason === 'string' && req.body.reason.trim()
        ? req.body.reason.trim().slice(0, 300)
        : 'Owner initiated human takeover from dashboard.';
    const nowIso = new Date().toISOString();
    const upd = sqlite
      .prepare(
        `UPDATE conversations
         SET mode = 'human', handoff_reason = ?, handoff_at = ?, handoff_by = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ?`
      )
      .run(reason, nowIso, req.authUser!.id, nowIso, req.params.id, tenantId);
    if (upd.changes === 0) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    enqueueSignedEvent({
      tenantId,
      eventType: 'conversation.handoff',
      correlationId: (req as RawBodyRequest).correlationId,
      data: { conversationId: req.params.id, reason, mode: 'human' },
    });
    res.json({ mode: 'human', canAiRespond: false });
  }
);

app.post(
  '/api/tenant/conversations/:id/resume-ai',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const upd = sqlite
      .prepare(
        `UPDATE conversations
         SET mode = 'ai', handoff_reason = NULL, handoff_at = NULL, handoff_by = NULL, updated_at = ?
         WHERE id = ? AND tenant_id = ?`
      )
      .run(new Date().toISOString(), req.params.id, tenantId);
    if (upd.changes === 0) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    enqueueSignedEvent({
      tenantId,
      eventType: 'conversation.ai_resumed',
      correlationId: (req as RawBodyRequest).correlationId,
      data: { conversationId: req.params.id, mode: 'ai' },
    });
    res.json({ mode: 'ai', canAiRespond: true });
  }
);

// Tenant Integration Credentials & Channel Settings (Web Dashboard ONLY)
app.get(
  '/api/tenant/integrations/settings',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const row = sqlite
      .prepare(
        `SELECT tenant_id, whatsapp_phone_number_id, whatsapp_business_account_id,
                CASE WHEN whatsapp_verify_token_hash IS NOT NULL THEN 1 ELSE 0 END as verify_token_configured,
                n8n_webhook_url,
                CASE WHEN n8n_webhook_secret_enc IS NOT NULL THEN 1 ELSE 0 END as webhook_secret_configured,
                tax_rate, reservation_ttl_minutes, currency, updated_at
         FROM tenant_channels WHERE tenant_id = ?`
      )
      .get(tenantId);
    res.json({ settings: row ?? { tenant_id: tenantId, tax_rate: 0.05, reservation_ttl_minutes: 30, currency: 'INR' } });
  }
);

app.put(
  '/api/tenant/integrations/settings',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const {
      whatsappPhoneNumberId,
      whatsappBusinessAccountId,
      whatsappVerifyToken,
      n8nWebhookUrl,
      n8nWebhookSecret,
      taxRate,
      reservationTtlMinutes,
    } = req.body ?? {};

    if (n8nWebhookUrl && typeof n8nWebhookUrl === 'string') {
      const check = validateOutboundWebhookUrl(n8nWebhookUrl.trim());
      if (!check.valid) {
        res.status(400).json({ error: check.reason });
        return;
      }
    }

    const existing = sqlite
      .prepare('SELECT * FROM tenant_channels WHERE tenant_id = ?')
      .get(tenantId) as Record<string, unknown> | undefined;

    const nowIso = new Date().toISOString();
    const safeTaxRate =
      taxRate !== undefined && Number(taxRate) >= 0 && Number(taxRate) <= 0.5
        ? Number(taxRate)
        : Number(existing?.tax_rate ?? 0.05);
    const safeTtl =
      reservationTtlMinutes !== undefined
        ? Math.max(5, Math.min(1440, Math.floor(Number(reservationTtlMinutes))))
        : Number(existing?.reservation_ttl_minutes ?? 30);

    const nextPhoneId =
      whatsappPhoneNumberId !== undefined
        ? String(whatsappPhoneNumberId || '').trim() || null
        : (existing?.whatsapp_phone_number_id as string | null) ?? null;
    const nextWabaId =
      whatsappBusinessAccountId !== undefined
        ? String(whatsappBusinessAccountId || '').trim() || null
        : (existing?.whatsapp_business_account_id as string | null) ?? null;
    const nextVerifyHash =
      typeof whatsappVerifyToken === 'string' && whatsappVerifyToken.trim()
        ? hashToken(whatsappVerifyToken.trim())
        : (existing?.whatsapp_verify_token_hash as string | null) ?? null;
    const nextWebhookUrl =
      n8nWebhookUrl !== undefined
        ? String(n8nWebhookUrl || '').trim() || null
        : (existing?.n8n_webhook_url as string | null) ?? null;
    const nextWebhookSecretEnc =
      typeof n8nWebhookSecret === 'string' && n8nWebhookSecret.trim()
        ? encryptSecret(n8nWebhookSecret.trim())
        : (existing?.n8n_webhook_secret_enc as string | null) ?? null;

    sqlite
      .prepare(
        `INSERT INTO tenant_channels (
          tenant_id, whatsapp_phone_number_id, whatsapp_business_account_id,
          whatsapp_verify_token_hash, n8n_webhook_url, n8n_webhook_secret_enc,
          tax_rate, reservation_ttl_minutes, currency, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'INR', ?)
        ON CONFLICT(tenant_id) DO UPDATE SET
          whatsapp_phone_number_id = excluded.whatsapp_phone_number_id,
          whatsapp_business_account_id = excluded.whatsapp_business_account_id,
          whatsapp_verify_token_hash = excluded.whatsapp_verify_token_hash,
          n8n_webhook_url = excluded.n8n_webhook_url,
          n8n_webhook_secret_enc = excluded.n8n_webhook_secret_enc,
          tax_rate = excluded.tax_rate,
          reservation_ttl_minutes = excluded.reservation_ttl_minutes,
          updated_at = excluded.updated_at`
      )
      .run(
        tenantId,
        nextPhoneId,
        nextWabaId,
        nextVerifyHash,
        nextWebhookUrl,
        nextWebhookSecretEnc,
        safeTaxRate,
        safeTtl,
        nowIso
      );

    res.json({ updated: true });
  }
);

app.get(
  '/api/tenant/integrations/credentials',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    // NEVER return api_key_hash or hmac_secret_enc!
    const rows = sqlite
      .prepare(
        `SELECT id, label, key_prefix, require_hmac, scopes_json, rate_limit_per_min,
                status, last_used_at, expires_at, created_at, revoked_at
         FROM integration_credentials
         WHERE tenant_id = ?
         ORDER BY created_at DESC`
      )
      .all(tenantId) as Array<Record<string, unknown>>;

    res.json({
      credentials: rows.map((r) => ({
        id: String(r.id),
        label: String(r.label),
        keyPrefix: String(r.key_prefix),
        requireHmac: Boolean(r.require_hmac),
        scopes: JSON.parse(String(r.scopes_json || '[]')),
        rateLimitPerMin: Number(r.rate_limit_per_min),
        status: String(r.status),
        lastUsedAt: r.last_used_at ? String(r.last_used_at) : null,
        expiresAt: r.expires_at ? Number(r.expires_at) : null,
        createdAt: String(r.created_at),
        revokedAt: r.revoked_at ? String(r.revoked_at) : null,
      })),
    });
  }
);

app.post(
  '/api/tenant/integrations/credentials',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const { label, scopes, requireHmac, rateLimitPerMin, expiresInDays } = req.body ?? {};
    const cleanLabel = typeof label === 'string' && label.trim().length >= 2 ? label.trim().slice(0, 80) : 'n8n AI Agent';
    const validScopes: IntegrationScope[] = Array.isArray(scopes)
      ? scopes.filter((s): s is IntegrationScope => ALL_INTEGRATION_SCOPES.includes(s))
      : [...ALL_INTEGRATION_SCOPES];
    if (validScopes.length === 0) {
      res.status(400).json({ error: 'Select at least one valid integration scope.' });
      return;
    }

    const material = generateApiCredentialMaterial();
    const id = `icred_${Date.now().toString(36)}_${generateOpaqueToken(4)}`;
    const nowIso = new Date().toISOString();
    const expiresAt =
      expiresInDays && Number(expiresInDays) > 0
        ? Date.now() + Math.floor(Number(expiresInDays)) * 24 * 60 * 60 * 1000
        : null;

    sqlite
      .prepare(
        `INSERT INTO integration_credentials (
          id, tenant_id, label, key_prefix, api_key_hash, hmac_secret_enc,
          require_hmac, scopes_json, rate_limit_per_min, status, expires_at,
          created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`
      )
      .run(
        id,
        tenantId,
        cleanLabel,
        material.keyPrefix,
        material.apiKeyHash,
        material.hmacSecretEnc,
        requireHmac ? 1 : 0,
        JSON.stringify(validScopes),
        Math.max(10, Math.min(2000, Math.floor(Number(rateLimitPerMin) || 120))),
        expiresAt,
        req.authUser!.id,
        nowIso
      );

    logAuthEvent(
      req.authUser!.id,
      req.authUser!.email,
      'INTEGRATION_CREDENTIAL_CREATED',
      getClientIp(req),
      `Created credential ${material.keyPrefix} for tenant ${tenantId}`
    );

    // Return plaintext secrets ONCE on creation
    res.status(201).json({
      id,
      label: cleanLabel,
      keyPrefix: material.keyPrefix,
      apiKey: material.apiKey,
      hmacSecret: material.hmacSecret,
      requireHmac: Boolean(requireHmac),
      scopes: validScopes,
      warning: 'Save apiKey and hmacSecret now. They will never be displayed again.',
    });
  }
);

app.post(
  '/api/tenant/integrations/credentials/:id/rotate',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const existing = sqlite
      .prepare('SELECT * FROM integration_credentials WHERE id = ? AND tenant_id = ?')
      .get(req.params.id, tenantId) as Record<string, unknown> | undefined;
    if (!existing || existing.status !== 'active') {
      res.status(404).json({ error: 'Active credential not found for this tenant.' });
      return;
    }

    const material = generateApiCredentialMaterial();
    const newId = `icred_${Date.now().toString(36)}_${generateOpaqueToken(4)}`;
    const nowIso = new Date().toISOString();

    sqlite.exec('BEGIN IMMEDIATE');
    sqlite
      .prepare("UPDATE integration_credentials SET status = 'revoked', revoked_at = ? WHERE id = ? AND tenant_id = ?")
      .run(nowIso, String(existing.id), tenantId);
    sqlite
      .prepare(
        `INSERT INTO integration_credentials (
          id, tenant_id, label, key_prefix, api_key_hash, hmac_secret_enc,
          require_hmac, scopes_json, rate_limit_per_min, status, expires_at,
          created_by, created_at, rotated_from_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`
      )
      .run(
        newId,
        tenantId,
        String(existing.label),
        material.keyPrefix,
        material.apiKeyHash,
        material.hmacSecretEnc,
        Number(existing.require_hmac),
        String(existing.scopes_json),
        Number(existing.rate_limit_per_min),
        existing.expires_at !== null && existing.expires_at !== undefined
          ? Number(existing.expires_at)
          : null,
        req.authUser!.id,
        nowIso,
        String(existing.id)
      );
    sqlite.exec('COMMIT');

    res.status(201).json({
      id: newId,
      rotatedFromId: String(existing.id),
      keyPrefix: material.keyPrefix,
      apiKey: material.apiKey,
      hmacSecret: material.hmacSecret,
      warning: 'Previous credential revoked immediately. Save the new apiKey and hmacSecret now.',
    });
  }
);

app.delete(
  '/api/tenant/integrations/credentials/:id',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const upd = sqlite
      .prepare("UPDATE integration_credentials SET status = 'revoked', revoked_at = ? WHERE id = ? AND tenant_id = ?")
      .run(new Date().toISOString(), req.params.id, tenantId);
    if (upd.changes === 0) {
      res.status(404).json({ error: 'Credential not found for this tenant.' });
      return;
    }
    res.json({ revoked: true });
  }
);

app.get(
  '/api/tenant/integrations/deliveries',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const rows = sqlite
      .prepare(
        `SELECT id, event_type, target_url, status, attempts, last_http_status,
                last_error, correlation_id, created_at, delivered_at
         FROM outbound_webhook_deliveries
         WHERE tenant_id = ?
         ORDER BY rowid DESC LIMIT 50`
      )
      .all(tenantId);
    res.json({ deliveries: rows });
  }
);

app.patch(
  '/api/tenant/plan',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    const { planId } = req.body ?? {};
    const plan = SUBSCRIPTION_PLANS.find((p) => p.id === planId);
    if (!tenantId || !plan) {
      res.status(400).json({ error: 'Invalid subscription plan.' });
      return;
    }
    const existing = sqlite.prepare('SELECT usage_json FROM tenants WHERE id = ?').get(tenantId) as
      | { usage_json: string }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Tenant not found.' });
      return;
    }
    const usage = JSON.parse(existing.usage_json);
    usage.ordersLimit = plan.limits.ordersPerMonth;
    usage.aiMessagesLimit = plan.limits.aiMessagesPerMonth;
    usage.whatsappConversationsLimit = plan.limits.whatsappConversationsPerMonth;

    sqlite
      .prepare('UPDATE tenants SET plan_id = ?, usage_json = ? WHERE id = ?')
      .run(plan.id, JSON.stringify(usage), tenantId);

    res.json({ updated: true, planId: plan.id });
  }
);

// Business Admin Staff Management (strictly scoped to own tenant)
app.post(
  '/api/tenant/staff',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const { fullName, email, staffRole } = req.body ?? {};
    if (!fullName || !isValidEmail(email) || !staffRole) {
      res.status(400).json({ error: 'Full name, valid email, and staff role are required.' });
      return;
    }

    const allowedStaffRoles = ['Kitchen Manager', 'Order Dispatcher', 'Inventory Clerk', 'Support Agent'];
    const safeRole = allowedStaffRoles.includes(staffRole) ? staffRole : 'Order Dispatcher';
    const id = `stf_${generateOpaqueToken(6)}`;

    sqlite
      .prepare(
        `INSERT INTO tenant_staff (id, tenant_id, full_name, email, staff_role, status, created_at)
         VALUES (?, ?, ?, ?, ?, 'Active', ?)`
      )
      .run(id, tenantId, String(fullName).trim(), normalizeEmail(email), safeRole, new Date().toISOString().slice(0, 10));

    res.status(201).json({ id });
  }
);

app.delete(
  '/api/tenant/staff/:id',
  requireAuth,
  requireRole('business_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const tenantId = resolveActiveTenantId(req);
    if (!tenantId) {
      res.status(403).json({ error: 'Tenant access required.' });
      return;
    }
    const result = sqlite
      .prepare('DELETE FROM tenant_staff WHERE id = ? AND tenant_id = ?')
      .run(req.params.id, tenantId);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Staff member not found in your workspace.' });
      return;
    }
    res.json({ deleted: true });
  }
);

// =========================
// EVENT ADMIN ROUTES (Strictly event operations — no superadmin billing or private chats)
// =========================

app.get(
  '/api/event-admin/dashboard',
  requireAuth,
  requireRole('event_admin', 'super_admin'),
  (_req, res) => {
    const jobs = sqlite
      .prepare('SELECT * FROM event_jobs ORDER BY rowid DESC')
      .all() as Record<string, unknown>[];
    const recentAudit = sqlite
      .prepare(
        `SELECT id, action, detail, created_at FROM auth_audit_logs
         ORDER BY rowid DESC LIMIT 12`
      )
      .all() as Record<string, unknown>[];

    const formattedJobs = jobs.map((j) => ({
      id: String(j.id),
      tenantName: String(j.tenant_name),
      jobType: String(j.job_type),
      eventChannel: String(j.event_channel),
      errorSummary: String(j.error_summary),
      attempts: Number(j.attempts),
      occurredAt: String(j.occurred_at),
      status: String(j.status),
      resolvedBy: j.resolved_by ? String(j.resolved_by) : null,
    }));

    const queued = formattedJobs.filter((j) => j.status === 'Queued Retry').length;
    const deadLetter = formattedJobs.filter((j) => j.status === 'Dead Letter').length;
    const resolved = formattedJobs.filter((j) => j.status === 'Resolved').length;

    res.json({
      summary: {
        totalEventsMonitored: formattedJobs.length,
        queuedRetries: queued,
        deadLetterCount: deadLetter,
        resolvedCount: resolved,
      },
      jobs: formattedJobs,
      auditEvents: recentAudit,
    });
  }
);

app.post(
  '/api/event-admin/jobs/:id/retry',
  requireAuth,
  requireRole('event_admin', 'super_admin'),
  (req: AuthenticatedRequest, res) => {
    const result = sqlite
      .prepare(
        `UPDATE event_jobs
         SET status = 'Resolved', attempts = attempts + 1, resolved_by = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(req.authUser!.full_name, new Date().toISOString(), req.params.id);

    if (result.changes === 0) {
      res.status(404).json({ error: 'Event job not found.' });
      return;
    }

    logAuthEvent(
      req.authUser!.id,
      req.authUser!.email,
      'EVENT_JOB_RETRIED',
      getClientIp(req),
      `Resolved job ${req.params.id}`
    );
    res.json({ resolved: true });
  }
);

// =========================
// SUPER ADMIN ROUTES (Strictly super_admin ONLY)
// =========================

app.get(
  '/api/superadmin/overview',
  requireAuth,
  requireRole('super_admin'),
  (_req, res) => {
    const tenantRows = sqlite.prepare('SELECT * FROM tenants ORDER BY created_at DESC').all() as Record<
      string,
      unknown
    >[];
    const jobs = sqlite.prepare('SELECT * FROM event_jobs ORDER BY rowid DESC').all() as Record<
      string,
      unknown
    >[];
    const eventAdmins = sqlite
      .prepare(
        `SELECT id, full_name, email, status, created_at
         FROM users WHERE role = 'event_admin' ORDER BY created_at DESC`
      )
      .all() as Record<string, unknown>[];

    const platformTenants = tenantRows.map((t) => {
      const plan = SUBSCRIPTION_PLANS.find((p) => p.id === t.plan_id);
      const usage = JSON.parse(String(t.usage_json || '{}'));
      const orderCountRow = sqlite
        .prepare('SELECT COUNT(*) as c FROM orders WHERE tenant_id = ?')
        .get(String(t.id)) as { c: number };
      return {
        id: String(t.id),
        name: String(t.name),
        businessType: String(t.business_type),
        city: String(t.city),
        planId: String(t.plan_id),
        status: String(t.status),
        monthlyRevenueInr: t.status === 'Active' ? (plan?.monthlyPriceInr ?? 2499) : 0,
        ordersThisMonth: Math.max(Number(usage.ordersThisMonth || 0), orderCountRow.c),
        aiCallsThisMonth: Number(usage.aiMessagesUsed || 0),
        whatsappMessagesThisMonth: Number(usage.whatsappConversationsUsed || 0),
        webhookSuccessRate: t.status === 'Suspended' ? 91.2 : 99.7,
        renewsAt: String(t.subscription_renews_at),
      };
    });

    res.json({
      tenants: platformTenants,
      failedJobs: jobs.map((j) => ({
        id: String(j.id),
        tenantName: String(j.tenant_name),
        jobType: String(j.job_type),
        errorSummary: String(j.error_summary),
        attempts: Number(j.attempts),
        occurredAt: String(j.occurred_at),
        status: String(j.status),
      })),
      eventAdmins: eventAdmins.map((u) => ({
        id: String(u.id),
        fullName: String(u.full_name),
        email: String(u.email),
        status: String(u.status),
        createdAt: String(u.created_at),
      })),
      growthSeries: PLATFORM_MONTHLY_GROWTH,
    });
  }
);

// ONLY Super Admin can create Event Admin accounts
app.post(
  '/api/superadmin/event-admins',
  requireAuth,
  requireRole('super_admin'),
  (req: AuthenticatedRequest, res) => {
    const { fullName, email, password } = req.body ?? {};
    if (!fullName || typeof fullName !== 'string' || fullName.trim().length < 2) {
      res.status(400).json({ error: 'Full name is required.' });
      return;
    }
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Valid email address is required.' });
      return;
    }
    const pwErr = validatePasswordStrength(password);
    if (pwErr) {
      res.status(400).json({ error: pwErr });
      return;
    }

    const normalized = normalizeEmail(email);
    const exists = sqlite.prepare('SELECT id FROM users WHERE email = ?').get(normalized);
    if (exists) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const userId = `usr_ea_${generateOpaqueToken(6)}`;
    sqlite
      .prepare(
        `INSERT INTO users (id, tenant_id, full_name, email, phone, password_hash, role, email_verified, status, created_at, updated_at)
         VALUES (?, NULL, ?, ?, '', ?, 'event_admin', 1, 'Active', ?, ?)`
      )
      .run(userId, fullName.trim(), normalized, hashPassword(password), now, now);

    logAuthEvent(
      req.authUser!.id,
      req.authUser!.email,
      'EVENT_ADMIN_CREATED',
      getClientIp(req),
      `Provisioned Event Admin ${normalized}`
    );

    res.status(201).json({
      id: userId,
      fullName: fullName.trim(),
      email: normalized,
      role: 'event_admin',
    });
  }
);

app.patch(
  '/api/superadmin/tenants/:id/status',
  requireAuth,
  requireRole('super_admin'),
  (req: AuthenticatedRequest, res) => {
    const existing = sqlite
      .prepare('SELECT id, status FROM tenants WHERE id = ?')
      .get(req.params.id) as { id: string; status: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Tenant not found.' });
      return;
    }
    const nextStatus = existing.status === 'Suspended' ? 'Active' : 'Suspended';
    sqlite.prepare('UPDATE tenants SET status = ? WHERE id = ?').run(nextStatus, existing.id);
    res.json({ id: existing.id, status: nextStatus });
  }
);

// Explicit JSON 404 for unknown API routes (never fall through to SPA HTML)
app.use('/api', (req, res) => {
  sendApiError(res, 404, 'NOT_FOUND', 'API endpoint not found.', (req as RawBodyRequest).correlationId);
});

// Safe global error handler (never leaks stack traces or internal secrets)
app.use((err: Error & { status?: number; type?: string }, req: Request, res: Response, _next: NextFunction) => {
  const cid = (req as RawBodyRequest).correlationId;
  if (err.type === 'entity.parse.failed') {
    sendApiError(res, 400, 'INVALID_JSON', 'Request body contains malformed JSON.', cid);
    return;
  }
  console.error(JSON.stringify({ level: 'error', msg: 'unhandled_server_error', cid, err: err.message }));
  if (req.path.startsWith('/api')) {
    sendApiError(res, err.status && err.status >= 400 && err.status < 600 ? err.status : 500, 'INTERNAL_ERROR', 'An unexpected server error occurred.', cid);
    return;
  }
  res.status(500).send('Internal Server Error');
});

// =========================
// VITE / STATIC SERVING
// =========================

async function startServer() {
  const PORT = 3000;
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`OrderPilot AI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
