import crypto from 'node:crypto';
import { db, withDbRetry } from './index.ts';
import { users, profiles, friends, messages, publicMessages, userSessions, siteSettings, userWorkspaceSync, vipCodes } from './schema.ts';
import { eq, and, desc, sql } from 'drizzle-orm';


const ENV_AUTH_SECRET = (process.env.AUTH_SECRET || process.env.SESSION_SECRET || '').trim();
const AUTH_SECRET_SETTING_KEY = 'auth_signing_secret';
let cachedAuthSecret: string | null = ENV_AUTH_SECRET.length >= 32 ? ENV_AUTH_SECRET : null;
let authSecretPromise: Promise<string> | null = null;
let ephemeralFallbackSecret: string | null = null;

export async function ensureAuthSecret(): Promise<string> {
  if (cachedAuthSecret) return cachedAuthSecret;
  if (!authSecretPromise) {
    authSecretPromise = (async () => {
      try {
        await ensureSiteSettingsTable();
        const existing = await db
          .select({ value: siteSettings.value })
          .from(siteSettings)
          .where(eq(siteSettings.key, AUTH_SECRET_SETTING_KEY))
          .limit(1);
        const stored = typeof existing[0]?.value === 'string' ? existing[0].value.trim() : '';
        if (stored.length >= 32) {
          cachedAuthSecret = stored;
          return stored;
        }
        const generated = crypto.randomBytes(48).toString('hex');
        await db.execute(sql`
          INSERT INTO site_settings (key, value, updated_at)
          VALUES (${AUTH_SECRET_SETTING_KEY}, ${generated}, NOW())
          ON CONFLICT (key) DO NOTHING;
        `);
        const confirmed = await db
          .select({ value: siteSettings.value })
          .from(siteSettings)
          .where(eq(siteSettings.key, AUTH_SECRET_SETTING_KEY))
          .limit(1);
        const winning = typeof confirmed[0]?.value === 'string' ? confirmed[0].value.trim() : '';
        if (winning.length >= 32) {
          cachedAuthSecret = winning;
          return winning;
        }
        cachedAuthSecret = generated;
        return generated;
      } catch (err) {
        console.error('Failed to load persistent auth signing secret from site_settings:', err);
        if (!ephemeralFallbackSecret) {
          ephemeralFallbackSecret = crypto.randomBytes(48).toString('hex');
        }
        return ephemeralFallbackSecret;
      } finally {
        authSecretPromise = null;
      }
    })();
  }
  return authSecretPromise;
}

export interface ProfileInput {
  name: string;
  avatar?: string;
  themeColor?: string;
  bio?: string;
  shortcuts?: string;
  preferences?: string;
  isDefault?: boolean;
}

export const VALID_ROLES = [
  'owner',
  'admin',
  'moderator',
  'VIP',
  'Discord Member',
  'Tester',
  'Beta User',
  'TSW User'
];

export function parseRoles(roleStr?: string | null): string[] {
  if (!roleStr) return ['TSW User'];
  const parts = roleStr.split(',').map(s => s.trim()).filter(Boolean);
  if (parts.length === 0) return ['TSW User'];
  const normalized = parts.map(p => {
    const matched = VALID_ROLES.find(r => r.toLowerCase() === p.toLowerCase());
    return matched || p;
  });
  return Array.from(new Set(normalized));
}

export function userHasRole(user: { id?: number; username?: string | null; email?: string | null; role?: string | null } | null | undefined, targetRole: string): boolean {
  if (!user) return false;
  const target = targetRole.toLowerCase().trim();
  if (target === 'owner' && isUserAdmin(user)) return true;
  const roles = parseRoles(user.role);
  return roles.some(r => r.toLowerCase() === target);
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  try {
    const [salt, key] = storedHash.split(':');
    if (!salt || !key) return false;
    const keyBuffer = Buffer.from(key, 'hex');
    const derivedKey = crypto.scryptSync(password, salt, 64);
    return crypto.timingSafeEqual(keyBuffer, derivedKey);
  } catch {
    return false;
  }
}

export interface SessionContext {
  userAgent?: string;
  ip?: string;
}

const INTERNAL_EMAIL_DOMAINS = ['@tswv2.local', '@guest.tswv2.local', '@scramjet.local'];

export function isRealEmailAddress(email?: string | null): boolean {
  const clean = String(email || '').trim().toLowerCase();
  if (!clean || !clean.includes('@')) return false;
  return !INTERNAL_EMAIL_DOMAINS.some(dom => clean.endsWith(dom));
}

export function isValidEmailFormat(email: string): boolean {
  const clean = String(email || '').trim();
  if (!clean || clean.length > 160) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean) && isRealEmailAddress(clean);
}

export function parseDeviceLabel(userAgent?: string): string {
  const ua = String(userAgent || '').trim();
  if (!ua) return 'Web Browser';
  let browser = 'Browser';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\//i.test(ua) || /Opera/i.test(ua)) browser = 'Opera';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = 'Safari';
  else if (/curl\//i.test(ua)) browser = 'API Client';

  let os = '';
  if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Windows NT/i.test(ua)) os = 'Windows';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/CrOS/i.test(ua)) os = 'ChromeOS';
  else if (/Linux/i.test(ua)) os = 'Linux';

  return os ? `${browser} on ${os}` : browser;
}

export function formatIpHint(ip?: string): string {
  const raw = String(ip || '').split(',')[0].trim().replace(/^::ffff:/, '');
  if (!raw) return '';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) {
    const parts = raw.split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.*`;
  }
  return raw.length > 18 ? raw.slice(0, 18) + '…' : raw;
}

export async function ensureUserSessionsTable() {
  // Provisioned via Drizzle schema (src/db/schema.ts); avoid runtime DDL.
  return;
}

export function createSessionToken(userId: number, username: string, jti?: string, secretOverride?: string): string {
  const secret = secretOverride || cachedAuthSecret || ephemeralFallbackSecret;
  if (!secret) {
    throw new Error('Authentication signing secret is not initialized.');
  }
  const payloadObj: Record<string, any> = {
    userId,
    username,
    exp: Date.now() + 30 * 24 * 60 * 60 * 1000
  };
  if (jti) payloadObj.jti = jti;
  const payload = JSON.stringify(payloadObj);
  const b64 = Buffer.from(payload).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(b64).digest('base64url');
  return `${b64}.${sig}`;
}

export function verifySessionToken(token: string, secretOverride?: string): { userId: number; username: string; jti: string | null } | null {
  if (!token || typeof token !== 'string') return null;
  const secret = secretOverride || cachedAuthSecret || ephemeralFallbackSecret;
  if (!secret) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [b64, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', secret).update(b64).digest('base64url');
  if (sig.length !== expectedSig.length) return null;
  try {
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) return null;
    const payload = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
    if (payload.exp && Date.now() > payload.exp) return null;
    if (!payload.userId) return null;
    return { userId: Number(payload.userId), username: payload.username, jti: typeof payload.jti === 'string' ? payload.jti : null };
  } catch {
    return null;
  }
}

export async function createUserSession(userId: number, username: string, ctx?: SessionContext) {
  const [secret] = await Promise.all([
    ensureAuthSecret(),
    ensureUserSessionsTable(),
  ]);
  const jti = 'ses_' + crypto.randomBytes(12).toString('hex');
  const label = parseDeviceLabel(ctx?.userAgent);
  const ipHint = formatIpHint(ctx?.ip);
  await withDbRetry(() => db.insert(userSessions).values({
    id: jti,
    userId,
    label,
    ipHint,
  }));
  const token = createSessionToken(userId, username, jti, secret);
  return { token, jti };
}

const sessionTouchCache = new Map<string, number>();
const sessionValidationCache = new Map<string, { valid: boolean; userId: number; expiresAt: number }>();
const SESSION_CACHE_TTL_MS = 30000;

export function invalidateSessionCacheByJti(jti?: string | null) {
  if (jti) sessionValidationCache.delete(jti);
}

export function invalidateSessionCacheForUser(userId: number, keepJti?: string | null) {
  for (const [jti, entry] of sessionValidationCache.entries()) {
    if (entry.userId === userId && (!keepJti || jti !== keepJti)) {
      sessionValidationCache.delete(jti);
    }
  }
}

export async function validateSessionToken(token: string): Promise<{ userId: number; username: string; jti: string | null } | null> {
  const secret = await ensureAuthSecret();
  const parsed = verifySessionToken(token, secret);
  if (!parsed) return null;
  if (await isUserScheduledForDeletion(parsed.userId)) return null;
  if (!parsed.jti) {
    // Legacy token before session table rollout: still valid while non-expired
    return parsed;
  }
  const jti = parsed.jti;
  const now = Date.now();
  const cached = sessionValidationCache.get(jti);
  if (cached && cached.expiresAt > now) {
    if (!cached.valid || cached.userId !== parsed.userId) return null;
    const lastTouched = sessionTouchCache.get(jti) || 0;
    if (now - lastTouched > 60000) {
      sessionTouchCache.set(jti, now);
      db.update(userSessions).set({ lastActiveAt: new Date() }).where(eq(userSessions.id, jti)).catch(() => {});
    }
    return parsed;
  }

  await ensureUserSessionsTable();
  const rows = await withDbRetry(() => db.select({
    id: userSessions.id,
    userId: userSessions.userId,
    revokedAt: userSessions.revokedAt,
  }).from(userSessions).where(eq(userSessions.id, jti)).limit(1));

  const valid = rows.length > 0 && rows[0].revokedAt === null && rows[0].userId === parsed.userId;
  if (sessionValidationCache.size > 1000) sessionValidationCache.clear();
  sessionValidationCache.set(jti, {
    valid,
    userId: parsed.userId,
    expiresAt: now + SESSION_CACHE_TTL_MS,
  });

  if (!valid) {
    return null;
  }
  const lastTouched = sessionTouchCache.get(jti) || 0;
  if (now - lastTouched > 60000) {
    sessionTouchCache.set(jti, now);
    db.update(userSessions).set({ lastActiveAt: new Date() }).where(eq(userSessions.id, jti)).catch(() => {});
  }
  return parsed;
}

export async function getActiveUserSessions(userId: number, currentJti?: string | null) {
  await ensureUserSessionsTable();
  const rows = await db.execute(sql`
    SELECT id, label, ip_hint as "ipHint", created_at as "createdAt", last_active_at as "lastActiveAt"
    FROM user_sessions
    WHERE user_id = ${userId} AND revoked_at IS NULL
    ORDER BY last_active_at DESC, created_at DESC
    LIMIT 30;
  `);
  return (rows.rows || []).map((r: any) => ({
    id: r.id,
    label: r.label || 'Web Browser',
    ipHint: r.ipHint || '',
    createdAt: r.createdAt,
    lastActiveAt: r.lastActiveAt,
    isCurrent: !!currentJti && r.id === currentJti,
  }));
}

export async function revokeSessionById(userId: number, sessionId: string) {
  await ensureUserSessionsTable();
  const cleanId = String(sessionId || '').trim();
  if (!cleanId) throw new Error('Invalid session identifier.');
  const updated = await db.update(userSessions)
    .set({ revokedAt: new Date() })
    .where(and(eq(userSessions.id, cleanId), eq(userSessions.userId, userId), sql`${userSessions.revokedAt} IS NULL`))
    .returning({ id: userSessions.id });
  if (updated.length === 0) {
    throw new Error('Session not found or already revoked.');
  }
  invalidateSessionCacheByJti(cleanId);
  return { success: true, revokedId: cleanId };
}

export async function revokeOtherSessions(userId: number, currentJti?: string | null) {
  await ensureUserSessionsTable();
  if (currentJti) {
    await db.execute(sql`
      UPDATE user_sessions
      SET revoked_at = NOW()
      WHERE user_id = ${userId} AND id != ${currentJti} AND revoked_at IS NULL;
    `);
  } else {
    await db.execute(sql`
      UPDATE user_sessions
      SET revoked_at = NOW()
      WHERE user_id = ${userId} AND revoked_at IS NULL;
    `);
  }
  invalidateSessionCacheForUser(userId, currentJti);
  return { success: true };
}

export async function revokeCurrentSession(token: string) {
  const secret = await ensureAuthSecret();
  const parsed = verifySessionToken(token, secret);
  if (!parsed || !parsed.jti) return { success: true };
  invalidateSessionCacheByJti(parsed.jti);
  await ensureUserSessionsTable();
  await db.update(userSessions)
    .set({ revokedAt: new Date() })
    .where(and(eq(userSessions.id, parsed.jti), eq(userSessions.userId, parsed.userId)));
  return { success: true };
}

export async function updateUserEmail(userId: number, currentPassword: string, newEmail: string) {
  const cleanEmail = String(newEmail || '').trim();
  if (!currentPassword) {
    throw new Error('Enter your current password to update your email.');
  }
  if (!isValidEmailFormat(cleanEmail)) {
    throw new Error('Enter a valid email address (for example, name@example.com).');
  }
  const existingUserRows = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (existingUserRows.length === 0 || !existingUserRows[0].passwordHash) {
    throw new Error('Account not found.');
  }
  const user = existingUserRows[0];
  if (!verifyPassword(currentPassword, user.passwordHash as string)) {
    throw new Error('Current password is incorrect.');
  }

  const dupRows = await db.select({ id: users.id }).from(users)
    .where(sql`lower(${users.email}) = lower(${cleanEmail}) AND ${users.id} != ${userId}`)
    .limit(1);
  if (dupRows.length > 0) {
    throw new Error('That email address is already linked to another account.');
  }

  await db.update(users).set({ email: cleanEmail }).where(eq(users.id, userId));
  return { success: true, email: cleanEmail, hasRealEmail: true };
}

export async function updateUserPassword(userId: number, currentPassword: string, newPassword: string, currentJti?: string | null) {
  if (!currentPassword) {
    throw new Error('Enter your current password.');
  }
  if (!newPassword || newPassword.length < 6) {
    throw new Error('New password must be at least 6 characters long.');
  }
  if (newPassword === currentPassword) {
    throw new Error('New password must be different from your current password.');
  }
  const existingUserRows = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (existingUserRows.length === 0 || !existingUserRows[0].passwordHash) {
    throw new Error('Account not found.');
  }
  const user = existingUserRows[0];
  if (!verifyPassword(currentPassword, user.passwordHash as string)) {
    throw new Error('Current password is incorrect.');
  }

  const newHash = hashPassword(newPassword);
  await db.update(users).set({ passwordHash: newHash }).where(eq(users.id, userId));
  await revokeOtherSessions(userId, currentJti);
  return { success: true };
}

const PENDING_DELETIONS_SETTING_KEY = 'pending_account_deletions';
const ACCOUNT_DELETION_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
type PendingDeletionEntry = { requestedAt: string; deleteAfter: string };
let pendingDeletionsCache: { map: Record<string, PendingDeletionEntry>; loadedAt: number } | null = null;
const PENDING_DELETIONS_CACHE_TTL_MS = 30000;

async function loadPendingDeletionsMap(forceFresh = false): Promise<Record<string, PendingDeletionEntry>> {
  const now = Date.now();
  if (!forceFresh && pendingDeletionsCache && now - pendingDeletionsCache.loadedAt < PENDING_DELETIONS_CACHE_TTL_MS) {
    return pendingDeletionsCache.map;
  }
  try {
    await ensureSiteSettingsTable();
    const rows = await db
      .select({ value: siteSettings.value })
      .from(siteSettings)
      .where(eq(siteSettings.key, PENDING_DELETIONS_SETTING_KEY))
      .limit(1);
    const raw = rows[0]?.value;
    const parsed = raw ? JSON.parse(raw) : {};
    const map: Record<string, PendingDeletionEntry> = parsed && typeof parsed === 'object' ? parsed : {};
    pendingDeletionsCache = { map, loadedAt: now };
    return map;
  } catch (err) {
    console.error('Failed to load pending account deletions:', err);
    return pendingDeletionsCache ? pendingDeletionsCache.map : {};
  }
}

async function savePendingDeletionsMap(map: Record<string, PendingDeletionEntry>) {
  await ensureSiteSettingsTable();
  const serialized = JSON.stringify(map);
  await db.execute(sql`
    INSERT INTO site_settings (key, value, updated_at)
    VALUES (${PENDING_DELETIONS_SETTING_KEY}, ${serialized}, NOW())
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
  `);
  pendingDeletionsCache = { map, loadedAt: Date.now() };
}

export async function isUserScheduledForDeletion(userId: number): Promise<PendingDeletionEntry | null> {
  const map = await loadPendingDeletionsMap();
  return map[String(userId)] || null;
}

export async function purgeExpiredAccountDeletions(): Promise<{ purgedCount: number }> {
  const map = await loadPendingDeletionsMap(true);
  const now = Date.now();
  let changed = false;
  let purgedCount = 0;

  for (const [uidStr, entry] of Object.entries(map)) {
    const deleteAfterMs = entry && entry.deleteAfter ? Date.parse(entry.deleteAfter) : 0;
    if (!deleteAfterMs || deleteAfterMs <= now) {
      const uid = Number(uidStr);
      if (Number.isInteger(uid) && uid > 0) {
        try {
          await db.delete(users).where(eq(users.id, uid));
          invalidateSessionCacheForUser(uid);
          purgedCount++;
        } catch (err) {
          console.error(`Failed to purge scheduled user deletion (${uid}):`, err);
          continue;
        }
      }
      delete map[uidStr];
      changed = true;
    }
  }

  if (changed) {
    await savePendingDeletionsMap(map);
  }
  return { purgedCount };
}

export async function scheduleAccountDeletion(userId: number) {
  const existing = await db.select({ id: users.id }).from(users).where(eq(users.id, userId)).limit(1);
  if (existing.length === 0) {
    throw new Error('Account not found.');
  }

  const now = Date.now();
  const requestedAt = new Date(now).toISOString();
  const deleteAfter = new Date(now + ACCOUNT_DELETION_GRACE_MS).toISOString();

  const map = await loadPendingDeletionsMap(true);
  map[String(userId)] = { requestedAt, deleteAfter };
  await savePendingDeletionsMap(map);

  // Revoke all sessions immediately so the deleted profile cannot stay active
  await revokeOtherSessions(userId, null);
  await clearUserBrowsingActivity(userId).catch(() => {});
  return { success: true, requestedAt, deleteAfter };
}

export interface UserBadge {
  id: string;
  label: string;
  description: string;
  icon: string;
  unlocked: boolean;
}

export async function computeUserBadges(
  userId: number,
  userRow?: { id: number; username?: string | null; email?: string | null; role?: string | null; createdAt?: Date | string | null } | null,
  profileRow?: { preferences?: string | null } | null
): Promise<{
  badges: UserBadge[];
  stats: { publicMessages: number; directMessages: number; friends: number; playlists: number };
}> {
  const u = userRow || (await getUserById(userId));
  let prof = profileRow;
  if (!prof) {
    const profRows = await db.select({ preferences: profiles.preferences }).from(profiles)
      .where(and(eq(profiles.userId, userId), eq(profiles.isDefault, true))).limit(1);
    prof = profRows[0] || null;
  }
  let prefs: any = {};
  try { prefs = JSON.parse(prof?.preferences || '{}'); } catch {}

  const [pubRes, dmRes, frRes] = await Promise.all([
    db.execute(sql`SELECT count(*)::int as c FROM public_messages WHERE user_id = ${userId}`),
    db.execute(sql`SELECT count(*)::int as c FROM messages WHERE sender_id = ${userId}`),
    db.execute(sql`SELECT count(*)::int as c FROM friends WHERE user_id = ${userId} AND status = 'accepted'`),
  ]);

  const pubCount = Number((pubRes.rows?.[0] as any)?.c || 0);
  const dmCount = Number((dmRes.rows?.[0] as any)?.c || 0);
  const friendCount = Number((frRes.rows?.[0] as any)?.c || 0);
  const playlistCount = Number.isFinite(Number(prefs?.musicPlaylistCount))
    ? Number(prefs.musicPlaylistCount)
    : (Array.isArray(prefs?.musicState?.playlists) ? prefs.musicState.playlists.length : 0);

  const totalMessages = pubCount + dmCount;
  const createdMs = u?.createdAt ? new Date(u.createdAt).getTime() : Date.now();
  const isEarly = (u?.id ? Number(u.id) <= 100 : false) || isUserAdmin(u) || createdMs < new Date('2027-01-01T00:00:00Z').getTime();

  const badges: UserBadge[] = [
    {
      id: 'early_member',
      label: 'Early Member',
      description: 'Joined TSW v2 during early release',
      icon: 'early',
      unlocked: isEarly,
    },
    {
      id: 'first_message',
      label: 'First Message',
      description: 'Posted your first message in Chat',
      icon: 'message',
      unlocked: totalMessages >= 1,
    },
    {
      id: 'chat_regular',
      label: 'Chat Regular',
      description: 'Sent 15 or more messages in Chat',
      icon: 'active',
      unlocked: totalMessages >= 15,
    },
    {
      id: 'connected',
      label: 'Connected',
      description: 'Added a friend on TSW',
      icon: 'friend',
      unlocked: friendCount >= 1,
    },
    {
      id: 'playlist_curator',
      label: 'Music Curator',
      description: 'Created a custom playlist in Music',
      icon: 'music',
      unlocked: playlistCount >= 1,
    },
  ];

  return {
    badges,
    stats: {
      publicMessages: pubCount,
      directMessages: dmCount,
      friends: friendCount,
      playlists: playlistCount,
    },
  };
}

export async function signUpUser(username: string, password: string, email?: string, sessionCtx?: SessionContext) {
  const cleanUsername = String(username || '').trim();
  if (cleanUsername.length < 3) {
    throw new Error('Username must be at least 3 characters long');
  }
  if (cleanUsername.length > 32) {
    throw new Error('Username must be 32 characters or fewer');
  }
  if (/[\r\n\t\x00-\x1f]/.test(cleanUsername)) {
    throw new Error('Username contains invalid characters');
  }
  if (!password || typeof password !== 'string' || password.length < 4) {
    throw new Error('Password must be at least 4 characters long');
  }
  if (password.length > 128) {
    throw new Error('Password must be 128 characters or fewer');
  }

  // Check existing username only among real registered accounts (never let anonymous guest rows block signups)
  const existing = await withDbRetry(() => db.select({ id: users.id })
    .from(users)
    .where(sql`lower(${users.username}) = lower(${cleanUsername}) AND (${users.passwordHash} IS NOT NULL OR lower(COALESCE(${users.role}, '')) IN ('owner', 'admin', 'moderator'))`)
    .limit(1));
  if (existing.length > 0) {
    throw new Error('Username is already taken. Please choose another.');
  }

  const uid = 'usr_' + crypto.randomBytes(8).toString('hex');
  const userEmail = `${uid}@tswv2.local`;
  const passwordHash = hashPassword(password);
  // Never grant privileged roles based on user-controlled signup fields.
  const role = 'TSW User';

  const inserted = await withDbRetry(() => db.insert(users).values({
    uid,
    username: cleanUsername,
    passwordHash,
    email: userEmail,
    role,
  }).returning());

  const user = inserted[0];
  if (!user) throw new Error('Failed to create account.');

  const starterShortcuts = [
    { name: 'YouTube', url: 'https://www.youtube.com' },
    { name: 'TikTok', url: 'https://www.tiktok.com' },
    { name: 'Geforce Now', url: 'https://play.geforcenow.com' },
    { name: 'Roblox', url: 'https://www.roblox.com' },
    { name: 'Twitch', url: 'https://www.twitch.tv' },
    { name: 'Snapchat', url: 'https://www.snapchat.com' },
    { name: 'Instagram', url: 'https://www.instagram.com' },
    { name: 'Discord', url: 'https://discord.com/app' },
    { name: 'GTA 5', url: 'gta5://options' },
    { name: 'Movies', url: 'https://sflix.to' }
  ];

  const initialProfile = await db.insert(profiles).values({
    userId: user.id,
    name: cleanUsername,
    avatar: 'astronaut',
    themeColor: '#5aa2ff',
    bio: 'Explorer of the cosmos',
    shortcuts: JSON.stringify(starterShortcuts),
    preferences: JSON.stringify({
      searchEngine: 'https://www.google.com/search?q=',
      stars: true,
      shoot: false,
      bg: 'stars',
      season: 'snow'
    }),
    isDefault: true,
  }).returning();

  const session = await createUserSession(user.id, cleanUsername, sessionCtx);
  mentionsListCache = null;
  const badgeInfo = await computeUserBadges(user.id, user, initialProfile[0]);
  return {
    user: {
      id: user.id,
      username: cleanUsername,
      email: user.email,
      hasRealEmail: isRealEmailAddress(user.email),
      role: user.role || role,
      roles: parseRoles(user.role || role),
      badges: badgeInfo.badges,
      stats: badgeInfo.stats,
    },
    profile: initialProfile[0],
    profiles: initialProfile[0] ? [initialProfile[0]] : [],
    token: session.token,
    isNewAccount: true,
  };
}

export async function loginUser(username: string, password: string, sessionCtx?: SessionContext) {
  const cleanUsername = String(username || '').trim();
  if (!cleanUsername || !password || typeof password !== 'string') {
    throw new Error('Username and password are required');
  }

  // Only match registered accounts that actually have a passwordHash so anonymous guest rows never shadow real logins
  const candidates = await withDbRetry(() => db.select().from(users)
    .where(sql`(lower(${users.username}) = lower(${cleanUsername}) OR lower(${users.email}) = lower(${cleanUsername})) AND ${users.passwordHash} IS NOT NULL`)
    .orderBy(desc(users.id))
    .limit(5));

  if (candidates.length === 0) {
    throw new Error('Invalid username or password');
  }

  const user = candidates.find(candidate => candidate.passwordHash && verifyPassword(password, candidate.passwordHash));
  if (!user) {
    throw new Error('Invalid username or password');
  }

  const pendingDeletion = await isUserScheduledForDeletion(user.id);
  if (pendingDeletion) {
    const deleteAfterMs = Date.parse(pendingDeletion.deleteAfter || '');
    if (deleteAfterMs && deleteAfterMs <= Date.now()) {
      await purgeExpiredAccountDeletions();
      throw new Error('This profile has been permanently deleted and cannot be recovered.');
    }
    throw new Error('This profile was deleted and all of its data will be permanently erased after 7 days.');
  }

  let userProfiles = await getUserProfiles(user.id);
  let activeProfile = userProfiles.find(p => p.isDefault) || userProfiles[0];
  if (!activeProfile) {
    activeProfile = await createProfile(user.id, {
      name: user.username || 'Voyager',
      avatar: userHasRole(user, 'owner') ? 'crown' : 'astronaut',
      themeColor: '#5aa2ff',
      bio: userHasRole(user, 'owner') ? 'TSW Creator & Owner' : 'Explorer of the cosmos',
      isDefault: true
    });
    userProfiles = [activeProfile];
  }

  const uname = user.username || user.email.split('@')[0];
  const session = await createUserSession(user.id, uname, sessionCtx);
  const badgeInfo = await computeUserBadges(user.id, user, activeProfile);
  return {
    user: {
      id: user.id,
      username: uname,
      email: user.email,
      hasRealEmail: isRealEmailAddress(user.email),
      role: user.role || 'TSW User',
      roles: parseRoles(user.role),
      badges: badgeInfo.badges,
      stats: badgeInfo.stats,
    },
    profile: activeProfile,
    profiles: userProfiles,
    token: session.token,
  };
}

export async function getUserById(userId: number) {
  const res = await withDbRetry(() => db.select({
    id: users.id,
    username: users.username,
    email: users.email,
    role: users.role,
    createdAt: users.createdAt,
  }).from(users).where(eq(users.id, userId)));
  return res[0] || null;
}

export async function getOrCreateUser(uid: string, email: string) {
  try {
    const existing = await db.select().from(users).where(eq(users.uid, uid));
    if (existing.length > 0) {
      return existing[0];
    }

    // Firebase-linked accounts receive the standard role; owner access is assigned separately.
    const role = 'TSW User';

    const inserted = await db.insert(users)
      .values({ uid, email, username: email.split('@')[0], role })
      .onConflictDoUpdate({
        target: users.uid,
        set: { email },
      })
      .returning();

    // Create a starter profile for new guest / user
    if (inserted[0]) {
      await db.insert(profiles).values({
        userId: inserted[0].id,
        name: email.split('@')[0] || 'Voyager',
        avatar: 'astronaut',
        themeColor: '#5aa2ff',
        bio: 'Explorer of the cosmos',
        shortcuts: JSON.stringify([
          { name: 'YouTube', url: 'https://www.youtube.com' },
          { name: 'TikTok', url: 'https://www.tiktok.com' },
          { name: 'Geforce Now', url: 'https://play.geforcenow.com' },
          { name: 'Roblox', url: 'https://www.roblox.com' },
          { name: 'Twitch', url: 'https://www.twitch.tv' },
          { name: 'Snapchat', url: 'https://www.snapchat.com' },
          { name: 'Instagram', url: 'https://www.instagram.com' },
          { name: 'Discord', url: 'https://discord.com/app' },
          { name: 'GTA 5', url: 'gta5://options' },
          { name: 'Movies', url: 'https://sflix.to' }
        ]),
        preferences: JSON.stringify({
          searchEngine: 'https://www.google.com/search?q=',
          stars: true,
          shoot: true,
          bg: 'stars',
          season: 'snow'
        }),
        isDefault: true,
      });
    }

    return inserted[0];
  } catch (error) {
    console.error('Database getOrCreateUser failed:', error);
    throw new Error('Database operation failed.', { cause: error });
  }
}

export async function getUserProfiles(userId: number) {
  try {
    return await withDbRetry(() => db.select().from(profiles).where(eq(profiles.userId, userId)).orderBy(desc(profiles.isDefault), desc(profiles.createdAt)));
  } catch (error) {
    console.error('Database getUserProfiles failed:', error);
    throw new Error('Database query failed.', { cause: error });
  }
}

export async function getProfilesByUid(uid: string) {
  try {
    const u = await db.select().from(users).where(eq(users.uid, uid));
    if (!u.length) return [];
    return await db.select().from(profiles).where(eq(profiles.userId, u[0].id)).orderBy(desc(profiles.isDefault), desc(profiles.createdAt));
  } catch (error) {
    console.error('Database getProfilesByUid failed:', error);
    throw new Error('Database query failed.', { cause: error });
  }
}

export async function createProfile(userId: number, data: ProfileInput) {
  try {
    // If set to default, clear other default profiles for this user
    if (data.isDefault) {
      await db.update(profiles)
        .set({ isDefault: false, updatedAt: new Date() })
        .where(eq(profiles.userId, userId));
    }

    const res = await db.insert(profiles).values({
      userId,
      name: data.name.trim(),
      avatar: data.avatar || 'astronaut',
      themeColor: data.themeColor || '#5aa2ff',
      bio: data.bio || '',
      shortcuts: typeof data.shortcuts === 'string' ? data.shortcuts : JSON.stringify(data.shortcuts || []),
      preferences: typeof data.preferences === 'string' ? data.preferences : JSON.stringify(data.preferences || {}),
      isDefault: !!data.isDefault,
    }).returning();

    return res[0];
  } catch (error) {
    console.error('Database createProfile failed:', error);
    throw new Error('Failed to create profile.', { cause: error });
  }
}

export async function updateProfile(profileId: number, userId: number, data: Partial<ProfileInput>) {
  try {
    if (data.isDefault) {
      await db.update(profiles)
        .set({ isDefault: false, updatedAt: new Date() })
        .where(eq(profiles.userId, userId));
    }

    const updateData: Record<string, any> = { updatedAt: new Date() };
    if (data.name !== undefined) updateData.name = data.name.trim();
    if (data.avatar !== undefined) updateData.avatar = data.avatar;
    if (data.themeColor !== undefined) updateData.themeColor = data.themeColor;
    if (data.bio !== undefined) updateData.bio = data.bio;
    if (data.shortcuts !== undefined) {
      updateData.shortcuts = typeof data.shortcuts === 'string' ? data.shortcuts : JSON.stringify(data.shortcuts);
    }
    if (data.preferences !== undefined) {
      updateData.preferences = typeof data.preferences === 'string' ? data.preferences : JSON.stringify(data.preferences);
    }
    if (data.isDefault !== undefined) updateData.isDefault = data.isDefault;

    const res = await db.update(profiles)
      .set(updateData)
      .where(and(eq(profiles.id, profileId), eq(profiles.userId, userId)))
      .returning();

    invalidatePublicMessagesCache();
    return res[0];
  } catch (error) {
    console.error('Database updateProfile failed:', error);
    throw new Error('Failed to update profile.', { cause: error });
  }
}

export async function deleteProfile(profileId: number, userId: number) {
  try {
    const res = await db.delete(profiles)
      .where(and(eq(profiles.id, profileId), eq(profiles.userId, userId)))
      .returning();

    return res[0];
  } catch (error) {
    console.error('Database deleteProfile failed:', error);
    throw new Error('Failed to delete profile.', { cause: error });
  }
}

let chatTablesReady = true;
export async function ensureChatTables() {
  // Tables (chat_presence, chat_typing, user_alerts, chat_reports, chat_moderation_logs, chat_message_reactions)
  // are defined in src/db/schema.ts and managed via Cloud SQL migrations.
  return;
}

export async function searchUsers(searchTerm: string, currentUserId: number) {
  await ensureChatTables();
  const term = searchTerm.trim().toLowerCase();
  if (!term) return [];
  const results = await db.select({
    id: users.id,
    username: users.username,
  }).from(users).where(sql`lower(${users.username}) LIKE ${'%' + term + '%'} AND ${users.id} != ${currentUserId} AND (password_hash IS NOT NULL OR COALESCE(role, '') = 'owner') AND email NOT LIKE '%@scramjet.local' AND email NOT LIKE '%@guest.tswv2.local' AND uid NOT LIKE 'guest_%' AND uid NOT LIKE 'system_%'`).limit(10);

  const friendRows = await db.select().from(friends).where(eq(friends.userId, currentUserId));
  const friendIds = new Set(friendRows.map(f => f.friendId));

  return results.map(u => ({
    id: u.id,
    username: u.username || 'User',
    isFriend: friendIds.has(u.id),
  }));
}

const PROFANITY_LIST = [
  'fuck', 'shit', 'bitch', 'asshole', 'cunt', 'dick', 'pussy', 'whore', 'slut',
  'fag', 'faggot', 'nigger', 'nigga', 'retard', 'cock', 'bastard', 'nazi', 'hitler'
];

export function filterProfanity(text: string): string {
  if (!text) return '';
  let res = text;
  for (const word of PROFANITY_LIST) {
    const regex = new RegExp(`\\b${word}\\b|\\b${word}s\\b|\\b${word}ing\\b|\\b${word}ed\\b`, 'gi');
    res = res.replace(regex, (match) => '*'.repeat(match.length));
  }
  return res;
}

export async function addFriend(userId: number, targetUsername: string) {
  await ensureChatTables();
  const cleanTarget = targetUsername.trim().replace(/^@/, '');
  const targetUserRows = await withDbRetry(() => db.select().from(users).where(
    sql`lower(${users.username}) = lower(${cleanTarget}) AND (password_hash IS NOT NULL OR COALESCE(role, '') = 'owner') AND email NOT LIKE '%@scramjet.local' AND email NOT LIKE '%@guest.tswv2.local' AND uid NOT LIKE 'guest_%' AND uid NOT LIKE 'system_%'`
  ).orderBy(users.id).limit(1));
  if (targetUserRows.length === 0) {
    throw new Error(`User "@${cleanTarget}" not found`);
  }
  const targetUser = targetUserRows[0];
  if (targetUser.id === userId) {
    throw new Error('You cannot add yourself as a friend');
  }

  // Check if existing friendship or request exists
  const existingRows = await db.select().from(friends).where(
    sql`(${friends.userId} = ${userId} AND ${friends.friendId} = ${targetUser.id}) OR (${friends.userId} = ${targetUser.id} AND ${friends.friendId} = ${userId})`
  );

  const existingFromMe = existingRows.find(r => r.userId === userId);
  const existingToMe = existingRows.find(r => r.userId === targetUser.id);

  if (existingFromMe && existingFromMe.status === 'accepted') {
    return {
      id: targetUser.id,
      friendId: targetUser.id,
      username: targetUser.username,
      status: 'accepted',
      isPending: false,
      message: `You are already friends with @${targetUser.username}!`,
    };
  }

  // If the target already sent us a request, approve it automatically!
  if (existingToMe && existingToMe.status === 'pending') {
    await db.execute(sql`
      INSERT INTO friends (user_id, friend_id, status)
      VALUES (${userId}, ${targetUser.id}, 'accepted')
      ON CONFLICT (user_id, friend_id) DO UPDATE SET status = 'accepted';
    `);
    await db.execute(sql`
      INSERT INTO friends (user_id, friend_id, status)
      VALUES (${targetUser.id}, ${userId}, 'accepted')
      ON CONFLICT (user_id, friend_id) DO UPDATE SET status = 'accepted';
    `);
    return {
      id: targetUser.id,
      friendId: targetUser.id,
      username: targetUser.username,
      status: 'accepted',
      isPending: false,
      message: `Accepted mutual friend request with @${targetUser.username}!`,
    };
  }

  // Otherwise create a pending friend request requiring their approval
  await db.execute(sql`
    INSERT INTO friends (user_id, friend_id, status)
    VALUES (${userId}, ${targetUser.id}, 'pending')
    ON CONFLICT (user_id, friend_id) DO UPDATE SET status = 'pending';
  `);

  return {
    id: targetUser.id,
    friendId: targetUser.id,
    username: targetUser.username,
    status: 'pending',
    isPending: true,
    message: `Friend request sent to @${targetUser.username}. Awaiting approval!`,
  };
}

export async function getIncomingFriendRequests(userId: number) {
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT f.id, f.user_id as "requesterId", u.username, f.created_at as "createdAt"
    FROM friends f
    JOIN users u ON u.id = f.user_id
    WHERE f.friend_id = ${userId} AND f.status = 'pending'
    ORDER BY f.created_at DESC;
  `);

  return (res.rows || []).map((r: any) => ({
    id: r.id,
    requesterId: r.requesterId,
    username: r.username || 'User',
    createdAt: r.createdAt,
  }));
}

export async function acceptFriendRequest(userId: number, requesterId: number) {
  await ensureChatTables();
  if (!Number.isInteger(userId) || !Number.isInteger(requesterId) || userId <= 0 || requesterId <= 0 || userId === requesterId) {
    throw new Error('Invalid friend request.');
  }

  // Use PostgreSQL directly so acceptance works with the existing directional
  // friends rows and the unique index already present in Cloud SQL.
  const accepted = await db.execute(sql`
    UPDATE friends
    SET status = 'accepted'
    WHERE user_id = ${requesterId}
      AND friend_id = ${userId}
      AND status = 'pending'
    RETURNING id;
  `);
  const acceptedRows = accepted.rows || [];
  if (acceptedRows.length === 0) {
    const existing = await db.execute(sql`
      SELECT status FROM friends
      WHERE user_id = ${requesterId} AND friend_id = ${userId}
      LIMIT 1;
    `);
    if (!existing.rows?.length || (existing.rows[0] as any).status !== 'accepted') {
      throw new Error('This friend request is no longer pending. Refresh your requests and try again.');
    }
  }

  await db.execute(sql`
    INSERT INTO friends (user_id, friend_id, status)
    VALUES (${userId}, ${requesterId}, 'accepted')
    ON CONFLICT (user_id, friend_id) DO UPDATE SET status = 'accepted';
  `);

  const reqUser = await getUserById(requesterId);
  if (!reqUser) throw new Error('The requesting account could not be found.');
  return { success: true, friend: reqUser };
}

export async function declineFriendRequest(userId: number, requesterId: number) {
  await ensureChatTables();
  await db.delete(friends).where(
    sql`${friends.userId} = ${requesterId} AND ${friends.friendId} = ${userId} AND ${friends.status} = 'pending'`
  );
  return { success: true };
}

export async function removeFriend(userId: number, friendId: number) {
  await ensureChatTables();
  await db.delete(friends).where(
    sql`(${friends.userId} = ${userId} AND ${friends.friendId} = ${friendId}) OR (${friends.userId} = ${friendId} AND ${friends.friendId} = ${userId})`
  );
  return { success: true };
}

export async function getFriendsList(userId: number) {
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT u.id, u.username,
      COALESCE(p.avatar, 'astronaut') as avatar,
      COALESCE(p.preferences, '{}') as "profilePreferences",
      cp.last_seen_at as "lastSeen",
      lm.content as "lastMessage",
      lm.created_at as "lastMessageTime",
      COALESCE(uc.unread_count, 0)::int as "unreadCount"
    FROM friends f
    JOIN users u ON u.id = f.friend_id
    LEFT JOIN profiles p ON p.user_id = u.id AND p.is_default = true
    LEFT JOIN chat_presence cp ON cp.user_id = u.id
    LEFT JOIN LATERAL (
      SELECT content, created_at
      FROM messages
      WHERE (sender_id = ${userId} AND receiver_id = u.id)
         OR (sender_id = u.id AND receiver_id = ${userId})
      ORDER BY created_at DESC
      LIMIT 1
    ) lm ON true
    LEFT JOIN (
      SELECT sender_id, count(*)::int AS unread_count
      FROM messages
      WHERE receiver_id = ${userId} AND is_read = false
      GROUP BY sender_id
    ) uc ON uc.sender_id = u.id
    WHERE f.user_id = ${userId} AND f.status = 'accepted'
    ORDER BY "unreadCount" DESC, "lastMessageTime" DESC NULLS LAST, u.username ASC
  `);

  const now = Date.now();
  return (res.rows || []).map((r: any) => {
    let prefs: any = {};
    try { prefs = JSON.parse(r.profilePreferences || '{}'); } catch {}
    const seenOnline = !!r.lastSeen && (now - new Date(r.lastSeen).getTime() < 90000);
    return {
    id: r.id,
    friendId: r.id,
    username: r.username,
    avatar: r.avatar || 'astronaut',
    profilePicture: typeof prefs.profilePicture === 'string' ? prefs.profilePicture : '',
    isOnline: seenOnline,
    online: seenOnline,
    lastSeen: r.lastSeen || null,
    lastMessage: r.lastMessage || null,
    lastMessageTime: r.lastMessageTime || null,
    unreadCount: Number(r.unreadCount || 0),
    unread: Number(r.unreadCount || 0) > 0,
  }; });
}

export async function getUnreadNotifications(userId: number) {
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT count(*)::int as "count", sender_id as "senderId"
    FROM messages
    WHERE receiver_id = ${userId} AND is_read = false
    GROUP BY sender_id;
  `);

  let totalUnread = 0;
  const bySender: Record<number, number> = {};
  (res.rows || []).forEach((row: any) => {
    const c = Number(row.count || 0);
    totalUnread += c;
    bySender[Number(row.senderId)] = c;
  });

  return { totalUnread, bySender };
}

const MEDIA_TOKEN_GLOBAL_RE = /\[\[img:\/api\/chat\/media\/[a-zA-Z0-9_-]{8,64}\]\]/g;
const MEDIA_TOKEN_EXTRACT_RE = /\[\[img:(\/api\/chat\/media\/[a-zA-Z0-9_-]{8,64})\]\]/;
const STRUCTURED_PREFIX_RE = /^(?:\[\[(?:r|f):[^\]]+\]\]\n)+/;

export function stripMediaTokens(text: string): string {
  return String(text || '').replace(MEDIA_TOKEN_GLOBAL_RE, '').replace(/\n{3,}/g, '\n\n').trim();
}

export function hasMediaToken(text: string): boolean {
  return MEDIA_TOKEN_EXTRACT_RE.test(String(text || ''));
}

export function extractMediaToken(text: string): string | null {
  const m = MEDIA_TOKEN_EXTRACT_RE.exec(String(text || ''));
  return m ? `[[img:${m[1]}]]` : null;
}

export function stripStructuredForPreview(text: string): string {
  let s = String(text || '').replace(STRUCTURED_PREFIX_RE, '');
  const hasImg = hasMediaToken(s);
  s = stripMediaTokens(s).replace(/\s+/g, ' ').trim();
  if (!s && hasImg) return '📷 Photo';
  if (hasImg) return `📷 ${s}`.slice(0, 120);
  return s.slice(0, 120);
}

const chatMediaMemCache = new Map<string, { mimeType: string; buffer: Buffer }>();
const CHAT_MEDIA_MEM_MAX = 40;
const CHAT_MEDIA_MAX_BYTES = 4 * 1024 * 1024;

function detectImageMimeFromMagicBytes(buf: Buffer): 'image/png' | 'image/jpeg' | 'image/gif' | 'image/webp' | null {
  if (!buf || buf.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
    buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a
  ) {
    return 'image/png';
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'image/jpeg';
  }
  // GIF: GIF87a / GIF89a
  if (
    buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) && buf[5] === 0x61
  ) {
    return 'image/gif';
  }
  // WebP: RIFF....WEBP
  if (
    buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 &&
    buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50
  ) {
    return 'image/webp';
  }
  return null;
}

export async function saveChatMedia(userId: number | null, dataUrl: string) {
  const raw = String(dataUrl || '').trim();
  const match = /^data:image\/(?:png|jpeg|jpg|gif|webp);base64,([A-Za-z0-9+/=\s]+)$/i.exec(raw);
  if (!match) {
    throw new Error('Only PNG, JPEG, GIF, and WebP images are supported.');
  }
  const cleanB64 = match[1].replace(/\s+/g, '');
  if (cleanB64.length > Math.ceil((CHAT_MEDIA_MAX_BYTES * 4) / 3) + 16) {
    throw new Error('Image is too large (max 4 MB).');
  }
  const buf = Buffer.from(cleanB64, 'base64');
  if (!buf.length || buf.length > CHAT_MEDIA_MAX_BYTES) {
    throw new Error('Image is too large (max 4 MB).');
  }
  const detectedMime = detectImageMimeFromMagicBytes(buf);
  if (!detectedMime) {
    throw new Error('Invalid image file. Only PNG, JPEG, GIF, and WebP pictures are allowed.');
  }
  const id = crypto.randomBytes(16).toString('base64url');
  const normalizedB64 = buf.toString('base64');
  await withDbRetry(() => db.execute(sql`
    INSERT INTO chat_media (id, user_id, channel, mime_type, data_base64, size_bytes)
    VALUES (${id}, ${userId}, 'media', ${detectedMime}, ${normalizedB64}, ${buf.length});
  `));
  if (chatMediaMemCache.size >= CHAT_MEDIA_MEM_MAX) {
    const oldest = chatMediaMemCache.keys().next().value;
    if (oldest) chatMediaMemCache.delete(oldest);
  }
  chatMediaMemCache.set(id, { mimeType: detectedMime, buffer: buf });
  return {
    id,
    url: `/api/chat/media/${id}`,
    mimeType: detectedMime,
    sizeBytes: buf.length,
  };
}

export async function getChatMediaById(id: string) {
  const cleanId = String(id || '').trim();
  if (!/^[a-zA-Z0-9_-]{12,64}$/.test(cleanId)) return null;
  const cached = chatMediaMemCache.get(cleanId);
  if (cached) return cached;
  const res = await withDbRetry(() => db.execute(sql`
    SELECT mime_type AS "mimeType", data_base64 AS "dataBase64"
    FROM chat_media
    WHERE id = ${cleanId}
    LIMIT 1;
  `));
  const row = (res.rows || [])[0] as any;
  if (!row || !row.dataBase64) return null;
  const allowed = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
  const mimeType = allowed.includes(row.mimeType) ? row.mimeType : 'image/png';
  const buffer = Buffer.from(String(row.dataBase64), 'base64');
  if (chatMediaMemCache.size >= CHAT_MEDIA_MEM_MAX) {
    const oldest = chatMediaMemCache.keys().next().value;
    if (oldest) chatMediaMemCache.delete(oldest);
  }
  chatMediaMemCache.set(cleanId, { mimeType, buffer });
  return { mimeType, buffer };
}

export async function chatMediaExists(id: string): Promise<boolean> {
  const cleanId = String(id || '').trim();
  if (!/^[a-zA-Z0-9_-]{12,64}$/.test(cleanId)) return false;
  if (chatMediaMemCache.has(cleanId)) return true;
  const res = await withDbRetry(() => db.execute(sql`
    SELECT id FROM chat_media WHERE id = ${cleanId} LIMIT 1;
  `));
  return Boolean(res.rows && res.rows.length > 0);
}

export async function getReactionsMapForMessages(
  type: 'dm' | 'public',
  messageIds: number[]
): Promise<Map<number, Array<{ emoji: string; count: number; userIds: number[] }>>> {
  const map = new Map<number, Array<{ emoji: string; count: number; userIds: number[] }>>();
  const cleanIds = Array.from(new Set((messageIds || []).map(Number).filter((n) => Number.isInteger(n) && n > 0)));
  if (!cleanIds.length) return map;
  try {
    const res = await withDbRetry(() => db.execute(sql`
      SELECT message_id AS "messageId", emoji, user_id AS "userId"
      FROM chat_message_reactions
      WHERE message_type = ${type}
        AND message_id IN (${sql.join(cleanIds.map((id) => sql`${id}`), sql`, `)})
      ORDER BY id ASC;
    `));
    const temp = new Map<number, Map<string, number[]>>();
    for (const row of (res.rows || []) as any[]) {
      const mid = Number(row.messageId);
      const em = String(row.emoji || '').trim();
      const uid = Number(row.userId);
      if (!mid || !em || !uid) continue;
      let byEmoji = temp.get(mid);
      if (!byEmoji) {
        byEmoji = new Map<string, number[]>();
        temp.set(mid, byEmoji);
      }
      let usersArr = byEmoji.get(em);
      if (!usersArr) {
        usersArr = [];
        byEmoji.set(em, usersArr);
      }
      if (!usersArr.includes(uid)) usersArr.push(uid);
    }
    for (const [mid, byEmoji] of temp.entries()) {
      const list: Array<{ emoji: string; count: number; userIds: number[] }> = [];
      for (const [emoji, userIds] of byEmoji.entries()) {
        list.push({ emoji, count: userIds.length, userIds });
      }
      list.sort((a, b) => b.count - a.count || a.emoji.localeCompare(b.emoji));
      map.set(mid, list);
    }
  } catch (err) {
    console.warn('Batch reactions fetch warning:', err);
  }
  return map;
}

export async function buildVerifiedReplyPrefix(
  type: 'dm' | 'public',
  replyToId: number | null | undefined,
  context: { channel?: string; userId?: number; friendId?: number }
): Promise<string> {
  const rid = Number(replyToId);
  if (!Number.isInteger(rid) || rid <= 0) return '';
  try {
    if (type === 'public') {
      const res = await withDbRetry(() => db.execute(sql`
        SELECT pm.id, pm.content, COALESCE(u.username, 'Member') AS username
        FROM public_messages pm
        LEFT JOIN users u ON u.id = pm.user_id
        WHERE pm.id = ${rid} AND pm.channel = ${context.channel || 'chat-1'}
        LIMIT 1;
      `));
      const row = (res.rows || [])[0] as any;
      if (!row) return '';
      const author = encodeURIComponent(String(row.username || 'Member').slice(0, 40));
      const snippet = encodeURIComponent(stripStructuredForPreview(String(row.content || '')).slice(0, 110));
      return `[[r:${row.id}|${author}|${snippet}]]\n`;
    } else {
      const uid = Number(context.userId);
      const fid = Number(context.friendId);
      const res = await withDbRetry(() => db.execute(sql`
        SELECT m.id, m.content, COALESCE(u.username, 'Member') AS username
        FROM messages m
        LEFT JOIN users u ON u.id = m.sender_id
        WHERE m.id = ${rid}
          AND ((m.sender_id = ${uid} AND m.receiver_id = ${fid}) OR (m.sender_id = ${fid} AND m.receiver_id = ${uid}))
        LIMIT 1;
      `));
      const row = (res.rows || [])[0] as any;
      if (!row) return '';
      const author = encodeURIComponent(String(row.username || 'Member').slice(0, 40));
      const snippet = encodeURIComponent(stripStructuredForPreview(String(row.content || '')).slice(0, 110));
      return `[[r:${row.id}|${author}|${snippet}]]\n`;
    }
  } catch {
    return '';
  }
}

export async function getDirectMessages(userId: number, friendId: number) {
  await ensureChatTables();
  const res = await withDbRetry(() => db.execute(sql`
    SELECT * FROM (
      SELECT id, sender_id AS "senderId", receiver_id AS "receiverId", content, is_read AS "isRead", created_at AS "createdAt"
      FROM messages
      WHERE (sender_id = ${userId} AND receiver_id = ${friendId})
         OR (sender_id = ${friendId} AND receiver_id = ${userId})
      ORDER BY created_at DESC, id DESC
      LIMIT 300
    ) latest
    ORDER BY latest."createdAt" ASC, latest.id ASC;
  `));

  const rows = (res.rows || []) as any[];
  const hasUnreadIncoming = rows.some((m) => Number(m.senderId) === Number(friendId) && Number(m.receiverId) === Number(userId) && !m.isRead);
  const [, reactionsMap] = await Promise.all([
    hasUnreadIncoming
      ? withDbRetry(() => db.update(messages)
          .set({ isRead: true })
          .where(and(eq(messages.senderId, friendId), eq(messages.receiverId, userId), eq(messages.isRead, false))))
      : Promise.resolve(),
    getReactionsMapForMessages('dm', rows.map((m) => Number(m.id))),
  ]);

  return rows.map(m => ({
    id: m.id,
    senderId: m.senderId,
    receiverId: m.receiverId,
    content: m.content,
    isRead: Number(m.receiverId) === Number(userId) ? true : Boolean(m.isRead),
    createdAt: m.createdAt,
    isMe: Number(m.senderId) === Number(userId),
    reactions: reactionsMap.get(Number(m.id)) || [],
  }));
}

export async function sendDirectMessage(
  senderId: number,
  receiverId: number,
  content: string,
  options?: { replyToId?: number | null }
) {
  if (Number(senderId) === Number(receiverId)) {
    throw new Error('You cannot send direct messages to yourself.');
  }
  const moderation = await getUserModerationState(senderId);
  if (moderation.banned) throw new Error('Your account is banned from TSW chat.');
  if (moderation.dmTimeoutUntil && new Date(moderation.dmTimeoutUntil).getTime() > Date.now()) {
    throw new Error('You are timed out from direct messages until ' + new Date(moderation.dmTimeoutUntil).toLocaleString());
  }
  await ensureChatTables();
  const stripped = stripMediaTokens(content.trim());
  if (!stripped) {
    if (hasMediaToken(content)) {
      throw new Error('Pictures can only be sent in #media.');
    }
    throw new Error('Message content cannot be empty');
  }
  const clean = filterProfanity(stripped);
  if (!clean) throw new Error('Message content cannot be empty');

  const rec = await withDbRetry(() => getUserById(receiverId));
  if (!rec) throw new Error('Recipient user not found');

  const replyPrefix = options?.replyToId
    ? await buildVerifiedReplyPrefix('dm', options.replyToId, { userId: senderId, friendId: receiverId })
    : '';
  const finalContent = `${replyPrefix}${clean}`;

  const inserted = await withDbRetry(() => db.insert(messages).values({
    senderId,
    receiverId,
    content: finalContent,
  }).returning());

  const msg = inserted[0];
  return {
    id: msg.id,
    senderId: msg.senderId,
    receiverId: msg.receiverId,
    content: msg.content,
    createdAt: msg.createdAt,
    isMe: true,
    reactions: [],
  };
}

export async function deleteDirectMessage(userId: number, messageId: number, isAdmin: boolean = false) {
  await ensureChatTables();
  const rows = isAdmin
    ? await db.delete(messages).where(eq(messages.id, messageId)).returning({
        id: messages.id,
        senderId: messages.senderId,
        receiverId: messages.receiverId,
      })
    : await db.delete(messages).where(
        and(eq(messages.id, messageId), eq(messages.senderId, userId))
      ).returning({
        id: messages.id,
        senderId: messages.senderId,
        receiverId: messages.receiverId,
      });
  const row = rows[0] || null;
  return {
    success: true,
    id: row ? row.id : messageId,
    senderId: row ? row.senderId : null,
    receiverId: row ? row.receiverId : null,
  };
}

export async function editDirectMessage(userId: number, messageId: number, content: string) {
  await ensureChatTables();
  const cleanBody = filterProfanity(stripMediaTokens(content.trim()));
  if (!cleanBody) throw new Error('Content cannot be empty');
  const existing = await db.select({ content: messages.content }).from(messages).where(
    and(eq(messages.id, messageId), eq(messages.senderId, userId))
  ).limit(1);
  const prefixMatch = existing[0] ? STRUCTURED_PREFIX_RE.exec(String(existing[0].content || '')) : null;
  const finalContent = `${prefixMatch ? prefixMatch[0] : ''}${cleanBody}`;
  const rows = await db.update(messages).set({ content: finalContent }).where(
    and(eq(messages.id, messageId), eq(messages.senderId, userId))
  ).returning({
    id: messages.id,
    senderId: messages.senderId,
    receiverId: messages.receiverId,
    content: messages.content,
  });
  const row = rows[0] || null;
  return {
    success: true,
    id: row ? row.id : messageId,
    senderId: row ? row.senderId : null,
    receiverId: row ? row.receiverId : null,
    content: row ? row.content : finalContent,
  };
}

export async function getOrCreateGuestUser(clientId: string, preferredName: string = 'Guest') {
  await ensureChatTables();
  const safeClientId = String(clientId || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || ('anon_' + Date.now().toString(36));
  const guestUid = `guest_${safeClientId}`;
  const existing = await db.select().from(users).where(eq(users.uid, guestUid)).limit(1);
  if (existing.length > 0) {
    return existing[0];
  }
  const cleanName = (preferredName || 'Guest').replace(/[^a-zA-Z0-9_ -]/g, '').trim().slice(0, 24) || 'Guest';
  const ins = await db.insert(users).values({
    uid: guestUid,
    username: cleanName,
    email: `${guestUid}@guest.tswv2.local`,
    role: 'TSW User',
  }).onConflictDoNothing({ target: users.uid }).returning();
  if (ins.length > 0) {
    const u = ins[0];
    await createProfile(u.id, {
      name: cleanName,
      avatar: 'astronaut',
      themeColor: '#5aa2ff',
      preferences: JSON.stringify({ bg: 'stars', stars: true, shoot: false, season: 'snow' }),
      isDefault: true,
    }).catch(() => {});
    return u;
  }
  const retry = await db.select().from(users).where(eq(users.uid, guestUid)).limit(1);
  if (retry.length > 0) return retry[0];
  throw new Error('Could not initialize guest chat session.');
}

const PUBLIC_CHANNELS = ['chat-1', 'chat-2', 'media', 'announcements'] as const;
const publicMessagesCache = new Map<string, { items: any[]; expiresAt: number }>();
const PUBLIC_CACHE_TTL_MS = 30_000;
let allPublicInFlight: Promise<Record<string, any[]>> | null = null;

export function invalidatePublicMessagesCache(channel?: string) {
  if (channel) publicMessagesCache.delete(channel);
  else publicMessagesCache.clear();
}

export function updatePublicCacheMessageReactions(
  channel: string | null | undefined,
  messageId: number,
  reactions: Array<{ emoji: string; count: number; userIds: number[] }>
) {
  const targets = channel ? [channel] : Array.from(publicMessagesCache.keys());
  for (const ch of targets) {
    const entry = publicMessagesCache.get(ch);
    if (!entry) continue;
    let changed = false;
    const nextItems = entry.items.map((m) => {
      if (Number(m.id) === Number(messageId)) {
        changed = true;
        return { ...m, reactions };
      }
      return m;
    });
    if (changed) {
      publicMessagesCache.set(ch, { items: nextItems, expiresAt: entry.expiresAt });
    }
  }
}

function mapPublicMessageRow(r: any, reactions: Array<{ emoji: string; count: number; userIds: number[] }> = []) {
  let prefs: any = {};
  try { prefs = JSON.parse(r.profilePreferences || '{}'); } catch {}
  return {
    id: r.id,
    channel: r.channel,
    userId: r.userId,
    username: r.username || 'Member',
    role: r.role || 'TSW User',
    roles: parseRoles(r.role),
    avatar: r.avatar || 'astronaut',
    themeColor: r.themeColor || '#5aa2ff',
    content: r.content,
    profilePicture: typeof prefs.profilePicture === 'string' ? prefs.profilePicture : '',
    createdAt: r.createdAt,
    reactions,
  };
}

export async function getAllPublicMessages(forceRefresh = false): Promise<Record<string, any[]>> {
  const now = Date.now();
  if (!forceRefresh) {
    let allFresh = true;
    const snap: Record<string, any[]> = {};
    for (const ch of PUBLIC_CHANNELS) {
      const entry = publicMessagesCache.get(ch);
      if (!entry || entry.expiresAt <= now) {
        allFresh = false;
        break;
      }
      snap[ch] = entry.items;
    }
    if (allFresh) return snap;
  }

  if (allPublicInFlight) {
    return allPublicInFlight;
  }

  allPublicInFlight = (async () => {
    const res = await withDbRetry(() => db.execute(sql`
      SELECT id, channel, "userId", content, "createdAt", username, role, avatar, "themeColor", "profilePreferences"
      FROM (
        SELECT pm.id, pm.channel, pm.user_id AS "userId", pm.content, pm.created_at AS "createdAt",
               COALESCE(u.username, 'Guest') AS username,
               COALESCE(u.role, 'TSW User') AS role,
               COALESCE(p.avatar, 'astronaut') AS avatar,
               COALESCE(p.theme_color, '#5aa2ff') AS "themeColor",
               COALESCE(p.preferences, '{}') AS "profilePreferences",
               ROW_NUMBER() OVER (PARTITION BY pm.channel ORDER BY pm.created_at DESC, pm.id DESC) AS rn
        FROM public_messages pm
        LEFT JOIN users u ON u.id = pm.user_id
        LEFT JOIN LATERAL (
          SELECT avatar, theme_color, preferences
          FROM profiles
          WHERE user_id = u.id
          ORDER BY is_default DESC, id ASC
          LIMIT 1
        ) p ON true
        WHERE pm.channel IN ('chat-1', 'chat-2', 'media', 'announcements')
      ) ranked
      WHERE ranked.rn <= 200
      ORDER BY ranked.channel ASC, ranked."createdAt" ASC, ranked.id ASC;
    `));

    const rows = (res.rows || []) as any[];
    const reactionsMap = await getReactionsMapForMessages('public', rows.map((r) => Number(r.id)));

    const grouped: Record<string, any[]> = {
      'chat-1': [],
      'chat-2': [],
      'media': [],
      'announcements': [],
    };
    for (const row of rows) {
      const ch = String(row.channel || 'chat-1').toLowerCase();
      if (grouped[ch]) grouped[ch].push(mapPublicMessageRow(row, reactionsMap.get(Number(row.id)) || []));
    }

    const exp = Date.now() + PUBLIC_CACHE_TTL_MS;
    for (const ch of PUBLIC_CHANNELS) {
      publicMessagesCache.set(ch, { items: grouped[ch], expiresAt: exp });
    }
    return grouped;
  })().finally(() => {
    allPublicInFlight = null;
  });

  return allPublicInFlight;
}

export async function getPublicMessages(channel: string) {
  const normalized = String(channel || '').trim().toLowerCase();
  const cleanChannel = (PUBLIC_CHANNELS as readonly string[]).includes(normalized) ? normalized : 'chat-1';

  const now = Date.now();
  const cached = publicMessagesCache.get(cleanChannel);
  if (cached && cached.expiresAt > now) {
    return cached.items;
  }

  // Warm all 4 channels in a single SQL query so switching channels is always instant
  const all = await getAllPublicMessages();
  return all[cleanChannel] || [];
}

export async function sendPublicMessage(
  channel: string,
  userId: number,
  content: string,
  options?: { replyToId?: number | null; mediaId?: string | null; verifiedMediaUrl?: string | null }
) {
  const moderation = await getUserModerationState(userId);
  if (moderation.banned) throw new Error('Your account is banned from TSW chat.');
  if (moderation.chatTimeoutUntil && new Date(moderation.chatTimeoutUntil).getTime() > Date.now()) {
    throw new Error('You are timed out from public chat until ' + new Date(moderation.chatTimeoutUntil).toLocaleString());
  }
  const normalized = String(channel || '').trim().toLowerCase();
  const cleanChannel = (PUBLIC_CHANNELS as readonly string[]).includes(normalized) ? normalized : 'chat-1';

  const requestedMediaId = options?.mediaId ? String(options.mediaId).trim() : '';
  const verifiedMediaUrl = options?.verifiedMediaUrl ? String(options.verifiedMediaUrl).trim() : '';
  if ((requestedMediaId || verifiedMediaUrl) && cleanChannel !== 'media') {
    throw new Error('Pictures can only be sent in #media.');
  }

  const rawText = String(content || '').trim();
  const hadRawMediaToken = hasMediaToken(rawText);
  if (hadRawMediaToken && cleanChannel !== 'media') {
    throw new Error('Pictures can only be sent in #media.');
  }

  // Always strip user-supplied raw media tokens so only verified media IDs can be attached
  const strippedText = stripMediaTokens(rawText);
  const cleanText = filterProfanity(strippedText);

  let attachedMediaToken = '';
  if (cleanChannel === 'media') {
    if (requestedMediaId) {
      const exists = await chatMediaExists(requestedMediaId);
      if (!exists) throw new Error('Uploaded picture could not be found. Please upload again.');
      attachedMediaToken = `[[img:/api/chat/media/${requestedMediaId}]]`;
    } else if (verifiedMediaUrl && /^\/api\/chat\/media\/[a-zA-Z0-9_-]{12,64}$/.test(verifiedMediaUrl)) {
      const mid = verifiedMediaUrl.split('/').pop() || '';
      const exists = await chatMediaExists(mid);
      if (!exists) throw new Error('Picture could not be found.');
      attachedMediaToken = `[[img:${verifiedMediaUrl}]]`;
    }
  }

  if (!cleanText && !attachedMediaToken) {
    throw new Error('Message content cannot be empty');
  }

  const [user, profilesList] = await withDbRetry(() => Promise.all([
    getUserById(userId),
    getUserProfiles(userId),
  ]));

  // Enforce read-only for announcements channel
  if (cleanChannel === 'announcements') {
    const isOwner = user?.role === 'owner' || isUserAdmin(user);
    if (!isOwner) {
      throw new Error('Announcements is a read-only channel. Only the owner can post announcements.');
    }
  }

  const replyPrefix = options?.replyToId
    ? await buildVerifiedReplyPrefix('public', options.replyToId, { channel: cleanChannel })
    : '';
  const bodyWithMedia = attachedMediaToken
    ? (cleanText ? `${cleanText}\n${attachedMediaToken}` : attachedMediaToken)
    : cleanText;
  const finalContent = `${replyPrefix}${bodyWithMedia}`;

  const inserted = await withDbRetry(() => db.insert(publicMessages).values({
    channel: cleanChannel,
    userId,
    content: finalContent,
  }).returning());

  const msg = inserted[0];
  const activeProfile = profilesList.find(p => p.isDefault) || profilesList[0];
  const formatted = {
    id: msg.id,
    channel: msg.channel,
    userId: msg.userId,
    username: user?.username || 'Member',
    role: user?.role || 'TSW User',
    roles: parseRoles(user?.role),
    avatar: activeProfile?.avatar || 'astronaut',
    themeColor: activeProfile?.themeColor || '#5aa2ff',
    profilePicture: (() => { try { const pr = JSON.parse(activeProfile?.preferences || '{}'); return typeof pr.profilePicture === 'string' ? pr.profilePicture : ''; } catch { return ''; } })(),
    content: msg.content,
    createdAt: msg.createdAt,
    reactions: [],
  };

  // Update hot cache in place so subsequent reads stay instant without an extra DB round-trip
  const existingCache = publicMessagesCache.get(cleanChannel);
  if (existingCache) {
    const nextItems = existingCache.items.filter((m) => Number(m.id) !== Number(formatted.id)).concat([formatted]);
    publicMessagesCache.set(cleanChannel, {
      items: nextItems.slice(-200),
      expiresAt: Date.now() + PUBLIC_CACHE_TTL_MS,
    });
  } else {
    invalidatePublicMessagesCache(cleanChannel);
  }

  return formatted;
}

export async function forwardChatMessage(
  actorUserId: number,
  params: {
    sourceType: 'public' | 'dm';
    sourceId: number;
    targetType: 'public' | 'dm';
    targetChannel?: string;
    targetFriendId?: number;
    note?: string;
  }
) {
  const { sourceType, sourceId, targetType, targetChannel, targetFriendId, note } = params;
  let sourceAuthor = 'Member';
  let sourceLabel = 'chat';
  let rawSourceContent = '';

  if (sourceType === 'public') {
    const res = await withDbRetry(() => db.execute(sql`
      SELECT pm.id, pm.channel, pm.content, COALESCE(u.username, 'Member') AS username
      FROM public_messages pm
      LEFT JOIN users u ON u.id = pm.user_id
      WHERE pm.id = ${sourceId}
      LIMIT 1;
    `));
    const row = (res.rows || [])[0] as any;
    if (!row) throw new Error('Original message not found.');
    sourceAuthor = String(row.username || 'Member').slice(0, 40);
    sourceLabel = `#${row.channel || 'chat-1'}`;
    rawSourceContent = String(row.content || '');
  } else {
    const res = await withDbRetry(() => db.execute(sql`
      SELECT m.id, m.content, COALESCE(u.username, 'Member') AS username
      FROM messages m
      LEFT JOIN users u ON u.id = m.sender_id
      WHERE m.id = ${sourceId}
        AND (m.sender_id = ${actorUserId} OR m.receiver_id = ${actorUserId})
      LIMIT 1;
    `));
    const row = (res.rows || [])[0] as any;
    if (!row) throw new Error('Original message not found.');
    sourceAuthor = String(row.username || 'Member').slice(0, 40);
    sourceLabel = 'Direct Message';
    rawSourceContent = String(row.content || '');
  }

  const withoutPrefixes = rawSourceContent.replace(STRUCTURED_PREFIX_RE, '');
  const mediaMatch = MEDIA_TOKEN_EXTRACT_RE.exec(withoutPrefixes);
  const mediaUrl = mediaMatch ? mediaMatch[1] : null;
  const plainBody = stripMediaTokens(withoutPrefixes).trim();
  const cleanNote = filterProfanity(stripMediaTokens(String(note || '').trim())).slice(0, 600);

  if (mediaUrl && !(targetType === 'public' && String(targetChannel || '').toLowerCase() === 'media')) {
    throw new Error('Messages with pictures can only be forwarded to #media.');
  }

  const fwdHeader = `[[f:${encodeURIComponent(sourceLabel)}|${encodeURIComponent(sourceAuthor)}]]\n`;
  const parts: string[] = [];
  if (cleanNote) parts.push(cleanNote);
  if (plainBody) parts.push(plainBody);
  const combinedText = `${fwdHeader}${parts.join('\n')}`.trim();

  if (targetType === 'public') {
    const destCh = (PUBLIC_CHANNELS as readonly string[]).includes(String(targetChannel || '').toLowerCase())
      ? String(targetChannel || '').toLowerCase()
      : 'chat-1';
    const message = await sendPublicMessage(destCh, actorUserId, combinedText, {
      verifiedMediaUrl: mediaUrl,
    });
    return { targetType: 'public' as const, channel: destCh, message };
  } else {
    const fid = Number(targetFriendId);
    if (!Number.isInteger(fid) || fid <= 0) throw new Error('Choose a valid friend.');
    const message = await sendDirectMessage(actorUserId, fid, combinedText);
    return { targetType: 'dm' as const, friendId: fid, message };
  }
}

export async function deletePublicMessage(userId: number, messageId: number, isAdmin: boolean) {
  const rows = isAdmin
    ? await db.delete(publicMessages).where(eq(publicMessages.id, messageId)).returning({
        id: publicMessages.id,
        channel: publicMessages.channel,
      })
    : await db.delete(publicMessages).where(
        and(eq(publicMessages.id, messageId), eq(publicMessages.userId, userId))
      ).returning({
        id: publicMessages.id,
        channel: publicMessages.channel,
      });
  const row = rows[0] || null;
  if (row?.channel) {
    const entry = publicMessagesCache.get(row.channel);
    if (entry) {
      publicMessagesCache.set(row.channel, {
        items: entry.items.filter((m) => Number(m.id) !== Number(row.id)),
        expiresAt: entry.expiresAt,
      });
    }
  } else {
    invalidatePublicMessagesCache();
  }
  return {
    success: true,
    id: row ? row.id : messageId,
    channel: row ? row.channel : null,
  };
}

export async function editPublicMessage(userId: number, messageId: number, content: string) {
  const cleanBody = filterProfanity(stripMediaTokens((content || '').trim()));
  const existing = await db.select({ content: publicMessages.content, channel: publicMessages.channel }).from(publicMessages).where(
    and(eq(publicMessages.id, messageId), eq(publicMessages.userId, userId))
  ).limit(1);
  const existingRow = existing[0] || null;
  const existingContent = existingRow ? String(existingRow.content || '') : '';
  const prefixMatch = STRUCTURED_PREFIX_RE.exec(existingContent);
  const existingImgToken = existingRow?.channel === 'media' ? extractMediaToken(existingContent) : null;
  if (!cleanBody && !existingImgToken) throw new Error('Message content cannot be empty');
  const nextBody = existingImgToken
    ? (cleanBody ? `${cleanBody}\n${existingImgToken}` : existingImgToken)
    : cleanBody;
  const finalContent = `${prefixMatch ? prefixMatch[0] : ''}${nextBody}`;

  const rows = await db.update(publicMessages).set({ content: finalContent }).where(
    and(eq(publicMessages.id, messageId), eq(publicMessages.userId, userId))
  ).returning({
    id: publicMessages.id,
    channel: publicMessages.channel,
    content: publicMessages.content,
  });
  const row = rows[0] || null;
  if (row?.channel) {
    const entry = publicMessagesCache.get(row.channel);
    if (entry) {
      publicMessagesCache.set(row.channel, {
        items: entry.items.map((m) => Number(m.id) === Number(row.id) ? { ...m, content: row.content, isEdited: true } : m),
        expiresAt: entry.expiresAt,
      });
    }
  } else {
    invalidatePublicMessagesCache();
  }
  return {
    success: true,
    id: row ? row.id : messageId,
    channel: row ? row.channel : null,
    content: row ? row.content : finalContent,
  };
}

export function isUserAdmin(user: { id?: number; username?: string | null; email?: string | null; role?: string | null } | null | undefined): boolean {
  if (!user) return false;
  // Privileges come only from a role stored on the account, never a display name or email string.
  return parseRoles(user.role).some(r => r.toLowerCase() === 'owner');
}

export async function getAdminMetrics() {
  // Metrics read only the core application tables; do not run chat-table setup here.
  // This keeps the owner dashboard available even if an optional chat migration fails.
  let usersCount = 0;
  let profilesCount = 0;
  let messagesCount = 0;
  let publicMsgCount = 0;
  let friendshipsCount = 0;
  let userAlertsCount = 0;
  let chatReportsCount = 0;
  let moderationLogsCount = 0;
  let reactionsCount = 0;
  let presenceCount = 0;
  let typingCount = 0;
  let recentUsers: any[] = [];
  let dbSize = '8.2 MB';
  let activeConnections = 1;
  let channelStats: Record<string, number> = { 'chat-1': 0, 'announcements': 0, 'general': 0 };
  let roleStats: Record<string, number> = {};

  const safeQuery = async (fn: () => Promise<any>, label?: string) => {
    try {
      return await fn();
    } catch (e) {
      if (label) console.warn(`${label} error:`, e);
      return null;
    }
  };

  const [
    userCountRes,
    profileCountRes,
    messageCountRes,
    publicMsgRes,
    friendRes,
    alertsRes,
    reportsRes,
    logsRes,
    rxRes,
    presRes,
    typeRes,
    sizeRes,
    connRes,
    chanRes,
    roleRes,
    recentUsersRes,
  ] = await Promise.all([
    safeQuery(() => db.execute(sql`
      SELECT count(*)::int as count 
      FROM users 
      WHERE (password_hash IS NOT NULL OR COALESCE(role, '') = 'owner') 
        AND email NOT LIKE '%@scramjet.local' 
        AND email NOT LIKE '%@guest.tswv2.local' 
        AND uid NOT LIKE 'guest_%' 
        AND uid NOT LIKE 'system_%';
    `), 'userCountRes'),
    safeQuery(() => db.execute(sql`
      SELECT count(*)::int as count 
      FROM profiles p
      JOIN users u ON p.user_id = u.id
      WHERE (u.password_hash IS NOT NULL OR COALESCE(u.role, '') = 'owner') 
        AND u.email NOT LIKE '%@scramjet.local' 
        AND u.email NOT LIKE '%@guest.tswv2.local' 
        AND u.uid NOT LIKE 'guest_%' 
        AND u.uid NOT LIKE 'system_%';
    `), 'profileCountRes'),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM messages;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM public_messages;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM friends;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM user_alerts;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM chat_reports;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM chat_moderation_logs;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM chat_message_reactions;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM chat_presence;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as count FROM chat_typing;`)),
    safeQuery(() => db.execute(sql`SELECT pg_size_pretty(pg_database_size(current_database())) as dbsize;`)),
    safeQuery(() => db.execute(sql`SELECT count(*)::int as connections FROM pg_stat_activity WHERE datname = current_database();`)),
    safeQuery(() => db.execute(sql`
      SELECT COALESCE(channel, 'general') as channel, count(*)::int as count 
      FROM public_messages 
      GROUP BY channel;
    `)),
    safeQuery(() => db.execute(sql`
      SELECT COALESCE(role, 'TSW User') as role, count(*)::int as count 
      FROM users 
      WHERE (password_hash IS NOT NULL OR COALESCE(role, '') = 'owner')
        AND email NOT LIKE '%@scramjet.local'
        AND email NOT LIKE '%@guest.tswv2.local'
        AND uid NOT LIKE 'guest_%'
        AND uid NOT LIKE 'system_%'
      GROUP BY role;
    `)),
    safeQuery(() => db.execute(sql`
      SELECT 
        u.id, 
        u.username, 
        u.email, 
        COALESCE(u.role, 'TSW User') as role, 
        u.created_at as "createdAt",
        (SELECT count(*)::int FROM public_messages WHERE user_id = u.id) as "messageCount"
      FROM users u
      WHERE (u.password_hash IS NOT NULL OR COALESCE(u.role, '') = 'owner' OR COALESCE(u.role, 'TSW User') != 'TSW User')
        AND u.email NOT LIKE '%@scramjet.local'
        AND u.email NOT LIKE '%@guest.tswv2.local'
        AND u.uid NOT LIKE 'guest_%'
        AND u.uid NOT LIKE 'system_%'
      ORDER BY u.id DESC
      LIMIT 100;
    `), 'recentUsersRes'),
  ]);

  usersCount = Number((userCountRes?.rows?.[0] as any)?.count || 0);
  profilesCount = Number((profileCountRes?.rows?.[0] as any)?.count || 0);
  messagesCount = Number((messageCountRes?.rows?.[0] as any)?.count || 0);
  publicMsgCount = Number((publicMsgRes?.rows?.[0] as any)?.count || 0);
  friendshipsCount = Number((friendRes?.rows?.[0] as any)?.count || 0);
  userAlertsCount = Number((alertsRes?.rows?.[0] as any)?.count || 0);
  chatReportsCount = Number((reportsRes?.rows?.[0] as any)?.count || 0);
  moderationLogsCount = Number((logsRes?.rows?.[0] as any)?.count || 0);
  reactionsCount = Number((rxRes?.rows?.[0] as any)?.count || 0);
  presenceCount = Number((presRes?.rows?.[0] as any)?.count || 0);
  typingCount = Number((typeRes?.rows?.[0] as any)?.count || 0);
  if (sizeRes?.rows?.[0]) dbSize = String((sizeRes.rows[0] as any).dbsize || '8.2 MB');
  if (connRes?.rows?.[0]) activeConnections = Number((connRes.rows[0] as any).connections || 1);
  (chanRes?.rows || []).forEach((row: any) => {
    channelStats[row.channel] = Number(row.count || 0);
  });
  (roleRes?.rows || []).forEach((row: any) => {
    roleStats[row.role] = Number(row.count || 0);
  });
  recentUsers = (recentUsersRes?.rows || []).map((r: any) => ({
    id: r.id,
    username: r.username || 'User',
    email: r.email,
    role: r.role || 'TSW User',
    roles: parseRoles(r.role),
    messageCount: Number(r.messageCount || 0),
    createdAt: r.createdAt
  }));

  const tableCounts = {
    users: usersCount,
    profiles: profilesCount,
    public_messages: publicMsgCount,
    messages: messagesCount,
    friends: friendshipsCount,
    user_alerts: userAlertsCount,
    chat_reports: chatReportsCount,
    chat_moderation_logs: moderationLogsCount,
    chat_message_reactions: reactionsCount,
    chat_presence: presenceCount,
    chat_typing: typingCount,
  };

  return {
    users: usersCount,
    profiles: profilesCount,
    directMessages: messagesCount,
    publicMessages: publicMsgCount,
    channelStats,
    roleStats,
    friendships: friendshipsCount,
    alertsCount: userAlertsCount,
    reportsCount: chatReportsCount,
    moderationLogsCount,
    reactionsCount,
    presenceCount,
    tableCounts,
    dbSize,
    activeConnections,
    recentUsers
  };
}

const ALLOWED_RECORD_TABLES: Record<string, { label: string; defaultSort: string }> = {
  users: { label: 'User Accounts', defaultSort: 'id DESC' },
  profiles: { label: 'Member Profiles & Shortcuts', defaultSort: 'id DESC' },
  public_messages: { label: 'Public Chat Messages', defaultSort: 'id DESC' },
  messages: { label: 'Direct Messages (DMs)', defaultSort: 'id DESC' },
  friends: { label: 'Friendships & Connections', defaultSort: 'id DESC' },
  user_alerts: { label: 'Owner Broadcast Alerts', defaultSort: 'id DESC' },
  chat_reports: { label: 'Moderation Reports', defaultSort: 'id DESC' },
  chat_moderation_logs: { label: 'Audit & Moderation Logs', defaultSort: 'id DESC' },
  chat_message_reactions: { label: 'Message Reactions', defaultSort: 'id DESC' },
  chat_presence: { label: 'Active User Presence', defaultSort: 'last_seen_at DESC' },
  chat_typing: { label: 'Active Typing Indicators', defaultSort: 'updated_at DESC' },
};

export async function getDatabaseTableRecords(tableName: string, search?: string, limit = 50, offset = 0) {
  const tableKey = String(tableName || '').trim().toLowerCase();
  if (!ALLOWED_RECORD_TABLES[tableKey]) {
    throw new Error(`Invalid table name "${tableName}". Must be one of: ${Object.keys(ALLOWED_RECORD_TABLES).join(', ')}`);
  }

  const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
  const safeOffset = Math.max(0, Number(offset) || 0);
  const cleanSearch = (search || '').trim();

  let countSql;
  let rowsSql;

  if (cleanSearch) {
    const searchPattern = `%${cleanSearch}%`;
    if (tableKey === 'users') {
      countSql = sql`SELECT count(*)::int as count FROM users WHERE username ILIKE ${searchPattern} OR email ILIKE ${searchPattern} OR role ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM users WHERE username ILIKE ${searchPattern} OR email ILIKE ${searchPattern} OR role ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else if (tableKey === 'profiles') {
      countSql = sql`SELECT count(*)::int as count FROM profiles WHERE name ILIKE ${searchPattern} OR bio ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM profiles WHERE name ILIKE ${searchPattern} OR bio ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else if (tableKey === 'public_messages') {
      countSql = sql`SELECT count(*)::int as count FROM public_messages WHERE content ILIKE ${searchPattern} OR channel ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM public_messages WHERE content ILIKE ${searchPattern} OR channel ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else if (tableKey === 'messages') {
      countSql = sql`SELECT count(*)::int as count FROM messages WHERE content ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM messages WHERE content ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else if (tableKey === 'user_alerts') {
      countSql = sql`SELECT count(*)::int as count FROM user_alerts WHERE message ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM user_alerts WHERE message ILIKE ${searchPattern} OR id::text ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else if (tableKey === 'chat_reports') {
      countSql = sql`SELECT count(*)::int as count FROM chat_reports WHERE reason ILIKE ${searchPattern} OR details ILIKE ${searchPattern} OR status ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM chat_reports WHERE reason ILIKE ${searchPattern} OR details ILIKE ${searchPattern} OR status ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else if (tableKey === 'chat_moderation_logs') {
      countSql = sql`SELECT count(*)::int as count FROM chat_moderation_logs WHERE action ILIKE ${searchPattern} OR reason ILIKE ${searchPattern};`;
      rowsSql = sql`SELECT * FROM chat_moderation_logs WHERE action ILIKE ${searchPattern} OR reason ILIKE ${searchPattern} ORDER BY id DESC LIMIT ${safeLimit} OFFSET ${safeOffset};`;
    } else {
      countSql = sql.raw(`SELECT count(*)::int as count FROM "${tableKey}";`);
      rowsSql = sql.raw(`SELECT * FROM "${tableKey}" LIMIT ${safeLimit} OFFSET ${safeOffset};`);
    }
  } else {
    const meta = ALLOWED_RECORD_TABLES[tableKey];
    countSql = sql.raw(`SELECT count(*)::int as count FROM "${tableKey}";`);
    rowsSql = sql.raw(`SELECT * FROM "${tableKey}" ORDER BY ${meta.defaultSort} LIMIT ${safeLimit} OFFSET ${safeOffset};`);
  }

  const [countRes, rowsRes] = await Promise.all([
    db.execute(countSql),
    db.execute(rowsSql)
  ]);

  const totalCount = Number((countRes.rows?.[0] as any)?.count || 0);
  const rawRows = (rowsRes.rows || []) as any[];

  // Sanitize sensitive values (e.g. password hashes)
  const rows = rawRows.map(row => {
    const copy = { ...row };
    if ('password_hash' in copy) {
      copy.password_hash = copy.password_hash ? '••••••••' : null;
    }
    return copy;
  });

  const columns = rows.length > 0 ? Object.keys(rows[0]) : [];

  return {
    success: true,
    table: tableKey,
    label: ALLOWED_RECORD_TABLES[tableKey].label,
    totalCount,
    returnedCount: rows.length,
    columns,
    rows,
    limit: safeLimit,
    offset: safeOffset,
    search: cleanSearch,
    availableTables: Object.keys(ALLOWED_RECORD_TABLES).map(k => ({
      key: k,
      label: ALLOWED_RECORD_TABLES[k].label
    }))
  };
}

export async function purgeExpiredPublicMessages() {
  return { success: true, count: 0 };
}

export async function updateUserRole(targetUserId: number, rolesInput: string | string[]) {
  await ensureChatTables();
  let rawParts: string[] = [];
  if (Array.isArray(rolesInput)) {
    rawParts = rolesInput;
  } else if (typeof rolesInput === 'string') {
    rawParts = rolesInput.split(',');
  }
  const cleanRoles = parseRoles(rawParts.join(','));
  const roleString = cleanRoles.join(', ');

  const updated = await db.update(users).set({ role: roleString }).where(eq(users.id, targetUserId)).returning({
    id: users.id,
    username: users.username,
    role: users.role,
  });

  if (updated.length === 0) {
    throw new Error('User not found');
  }
  invalidatePublicMessagesCache();
  return {
    ...updated[0],
    roles: parseRoles(updated[0].role)
  };
}

export async function getUserProfileCard(userIdOrUsername: number | string) {
  await ensureChatTables();
  let userRows: any[] = [];
  const rawStr = String(userIdOrUsername || '').trim();
  if (typeof userIdOrUsername === 'number' || /^\d+$/.test(rawStr)) {
    const id = typeof userIdOrUsername === 'number' ? userIdOrUsername : parseInt(rawStr, 10);
    userRows = await db.select().from(users).where(eq(users.id, id)).limit(1);
  }
  if (userRows.length === 0 && rawStr) {
    const uname = rawStr.replace(/^@/, '').trim();
    userRows = await db.select().from(users).where(sql`LOWER(${users.username}) = LOWER(${uname})`).limit(1);
  }
  if (userRows.length === 0) {
    throw new Error('User not found');
  }
  const u = userRows[0];
  const profRows = await db.select().from(profiles).where(and(eq(profiles.userId, u.id), eq(profiles.isDefault, true))).limit(1);
  const prof = profRows[0] || (await db.select().from(profiles).where(eq(profiles.userId, u.id)).limit(1))[0];
  let profilePreferences: any = {};
  try { profilePreferences = JSON.parse(prof?.preferences || '{}'); } catch {}
  const isOwner = isUserAdmin(u);
  const moderation = await getUserModerationState(u.id);
  const roles = parseRoles(u.role);
  if (isOwner && !roles.some(r => r.toLowerCase() === 'owner')) {
    roles.unshift('owner');
  }
  const badgeInfo = await computeUserBadges(u.id, u, prof);

  return {
    id: u.id,
    username: u.username || 'Voyager',
    role: u.role || 'TSW User',
    roles,
    isOwner,
    hasRealEmail: isRealEmailAddress(u.email),
    avatar: prof?.avatar || (isOwner ? 'crown' : 'astronaut'),
    bio: prof?.bio || (isOwner ? 'TSW Creator & Owner' : 'Explorer of the cosmos'),
    themeColor: prof?.themeColor || '#5aa2ff',
    profilePicture: typeof profilePreferences.profilePicture === 'string' ? profilePreferences.profilePicture : '',
    profileBanner: typeof profilePreferences.profileBanner === 'string' ? profilePreferences.profileBanner : '',
    badges: badgeInfo.badges,
    stats: badgeInfo.stats,
    moderation,
    createdAt: u.createdAt
  };
}

const moderationCache = new Map<number, { state: any; expiresAt: number }>();
const MODERATION_CACHE_TTL_MS = 20000;

export async function getUserModerationState(userId: number) {
  const now = Date.now();
  const cached = moderationCache.get(userId);
  if (cached && cached.expiresAt > now) {
    return cached.state;
  }
  const rows = await db.select({ preferences: profiles.preferences })
    .from(profiles)
    .where(and(eq(profiles.userId, userId), eq(profiles.isDefault, true)))
    .limit(1);
  let prefs: any = {};
  try { prefs = JSON.parse(rows[0]?.preferences || '{}'); } catch {}
  const moderation = prefs && typeof prefs.moderation === 'object' ? prefs.moderation : {};
  const state = {
    banned: moderation.banned === true,
    banReason: moderation.banReason || '',
    chatTimeoutUntil: moderation.chatTimeoutUntil || null,
    dmTimeoutUntil: moderation.dmTimeoutUntil || null,
    timeoutReason: moderation.timeoutReason || ''
  };
  if (moderationCache.size > 1000) moderationCache.clear();
  moderationCache.set(userId, { state, expiresAt: now + MODERATION_CACHE_TTL_MS });
  return state;
}

export async function updateUserModerationState(userId: number, patch: Record<string, any>) {
  moderationCache.delete(userId);
  let rows = await db.select().from(profiles)
    .where(and(eq(profiles.userId, userId), eq(profiles.isDefault, true))).limit(1);
  if (!rows.length) {
    const user = await getUserById(userId);
    if (!user) throw new Error('User not found');
    await createProfile(userId, { name: user.username || 'Voyager', isDefault: true });
    rows = await db.select().from(profiles)
      .where(and(eq(profiles.userId, userId), eq(profiles.isDefault, true))).limit(1);
  }
  const profile = rows[0];
  let prefs: any = {};
  try { prefs = JSON.parse(profile.preferences || '{}'); } catch {}
  const previous = prefs.moderation && typeof prefs.moderation === 'object' ? prefs.moderation : {};
  prefs.moderation = { ...previous, ...patch };
  await db.update(profiles).set({ preferences: JSON.stringify(prefs), updatedAt: new Date() })
    .where(eq(profiles.id, profile.id));
  moderationCache.delete(userId);
  return getUserModerationState(userId);
}

export async function updateUserBio(userId: number, bio: string) {
  await ensureChatTables();
  const cleanBio = filterProfanity(bio.trim()).slice(0, 300);
  const profs = await db.select().from(profiles).where(eq(profiles.userId, userId));
  if (profs.length > 0) {
    await db.update(profiles).set({ bio: cleanBio, updatedAt: new Date() }).where(eq(profiles.userId, userId));
  } else {
    await db.insert(profiles).values({
      userId,
      name: 'Voyager',
      bio: cleanBio,
      isDefault: true
    });
  }
  return { success: true, bio: cleanBio };
}

let mentionsListCache: { items: any[]; expiresAt: number } | null = null;
const MENTIONS_CACHE_TTL_MS = 30000;

export async function getAllMentionsList() {
  const now = Date.now();
  if (mentionsListCache && mentionsListCache.expiresAt > now) {
    return mentionsListCache.items;
  }
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT u.id, u.username, COALESCE(u.role, 'TSW User') as role,
           COALESCE(p.avatar, 'astronaut') as avatar,
           COALESCE(p.theme_color, '#5aa2ff') as "themeColor"
    FROM users u
    LEFT JOIN profiles p ON p.user_id = u.id AND p.is_default = true
    WHERE (u.password_hash IS NOT NULL OR COALESCE(u.role, '') = 'owner')
      AND u.email NOT LIKE '%@scramjet.local'
      AND u.email NOT LIKE '%@guest.tswv2.local'
      AND u.uid NOT LIKE 'guest_%'
      AND u.username IS NOT NULL AND u.username != ''
    ORDER BY u.username ASC
    LIMIT 250;
  `);

  const items = (res.rows || []).map((r: any) => ({
    id: r.id,
    username: r.username,
    role: r.role,
    roles: parseRoles(r.role),
    avatar: r.avatar || 'astronaut',
    themeColor: r.themeColor || '#5aa2ff'
  }));
  mentionsListCache = { items, expiresAt: now + MENTIONS_CACHE_TTL_MS };
  return items;
}

export async function getAllUsersForOwner() {
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT u.id, u.username, u.email, COALESCE(u.role, 'TSW User') as role,
           COALESCE(p.avatar, 'astronaut') as avatar
    FROM users u
    LEFT JOIN profiles p ON p.user_id = u.id AND p.is_default = true
    WHERE (u.password_hash IS NOT NULL OR COALESCE(u.role, '') = 'owner')
      AND u.email NOT LIKE '%@scramjet.local'
      AND u.email NOT LIKE '%@guest.tswv2.local'
      AND u.uid NOT LIKE 'guest_%'
      AND u.uid NOT LIKE 'system_%'
      AND u.username IS NOT NULL AND u.username != ''
    ORDER BY u.id ASC;
  `);

  return (res.rows || []).map((r: any) => ({
    id: r.id,
    username: r.username,
    email: r.email,
    role: r.role || 'TSW User',
    roles: parseRoles(r.role),
    avatar: r.avatar || 'astronaut',
  }));
}

export async function sendOfficialBotMessage(channel: string, content: string) {
  await ensureChatTables();
  const cleanChannel = (PUBLIC_CHANNELS as readonly string[]).includes(channel) ? channel : 'chat-1';
  let sysUser = await db.select().from(users).where(eq(users.username, 'TSW Official')).limit(1);
  let sysId: number;
  if (sysUser.length > 0) {
    sysId = sysUser[0].id;
  } else {
    const ins = await db.insert(users).values({
      uid: 'system_tsw_official_bot',
      username: 'TSW Official',
      email: 'official@tswv2.com',
      role: 'owner',
    }).returning({ id: users.id });
    sysId = ins[0].id;
    await createProfile(sysId, {
      name: 'TSW Official',
      avatar: 'lightning',
      themeColor: '#5aa2ff',
      isDefault: true,
    });
  }

  const inserted = await db.insert(publicMessages).values({
    channel: cleanChannel,
    userId: sysId,
    content,
  }).returning();

  invalidatePublicMessagesCache(cleanChannel);
  const msg = inserted[0];
  return {
    id: msg.id,
    channel: msg.channel,
    userId: sysId,
    username: 'TSW Official',
    role: 'owner',
    avatar: 'lightning',
    content: msg.content,
    createdAt: msg.createdAt,
    reactions: [],
  };
}

export async function toggleMessageReaction(userId: number, type: 'dm' | 'public', messageId: number, emoji: string) {
  await ensureChatTables();
  const cleanEmoji = String(emoji || '').trim().slice(0, 16);
  if (!cleanEmoji || !messageId) throw new Error('Choose a valid reaction.');
  let publicChannel: string | null = null;
  if (type === 'dm') {
    const owned = await db.execute(sql`SELECT id FROM messages WHERE id = ${messageId} AND (sender_id = ${userId} OR receiver_id = ${userId}) LIMIT 1`);
    if (!owned.rows?.length) throw new Error('Message not found.');
  } else {
    const owned = await db.execute(sql`SELECT id, channel FROM public_messages WHERE id = ${messageId} LIMIT 1`);
    if (!owned.rows?.length) throw new Error('Message not found.');
    publicChannel = (owned.rows[0] as any).channel || null;
  }
  const existing = await db.execute(sql`SELECT id FROM chat_message_reactions WHERE message_type = ${type} AND message_id = ${messageId} AND user_id = ${userId} AND emoji = ${cleanEmoji} LIMIT 1`);
  if (existing.rows?.length) {
    await db.execute(sql`DELETE FROM chat_message_reactions WHERE id = ${(existing.rows[0] as any).id}`);
  } else {
    await db.execute(sql`INSERT INTO chat_message_reactions (message_type,message_id,user_id,emoji) VALUES (${type},${messageId},${userId},${cleanEmoji}) ON CONFLICT DO NOTHING`);
  }
  const map = await getReactionsMapForMessages(type, [messageId]);
  const reactions = (map.get(messageId) || []).map((r) => ({
    ...r,
    mine: r.userIds.includes(userId),
  }));
  if (type === 'public') {
    updatePublicCacheMessageReactions(publicChannel, messageId, reactions.map(({ emoji: e, count, userIds }) => ({ emoji: e, count, userIds })));
  }
  return reactions;
}
export async function updateChatPresence(userId: number) {
  await ensureChatTables();
  await db.execute(sql`INSERT INTO chat_presence (user_id,last_seen_at) VALUES (${userId},NOW()) ON CONFLICT (user_id) DO UPDATE SET last_seen_at = NOW()`);
  return { success: true };
}
export async function updateChatTyping(userId: number, type: string, contextId: string, isTyping: boolean) {
  await ensureChatTables();
  if (isTyping) {
    await db.execute(sql`INSERT INTO chat_typing (user_id,chat_type,context_id,updated_at) VALUES (${userId},${type},${contextId},NOW()) ON CONFLICT (user_id,chat_type,context_id) DO UPDATE SET updated_at = NOW()`);
  } else {
    await db.execute(sql`DELETE FROM chat_typing WHERE user_id = ${userId} AND chat_type = ${type} AND context_id = ${contextId}`);
  }
  return { success: true };
}
export async function getChatTyping(userId: number, type: string, contextId: string) {
  await ensureChatTables();
  const result = await db.execute(sql`SELECT u.id, u.username FROM chat_typing t JOIN users u ON u.id = t.user_id WHERE t.chat_type = ${type} AND t.context_id = ${contextId} AND t.user_id <> ${userId} AND t.updated_at > NOW() - INTERVAL '8 seconds'`);
  return result.rows || [];
}
export async function getPresenceForUsers(userIds: number[]) {
  if (!userIds.length) return {};
  await ensureChatTables();
  const result = await db.execute(sql`SELECT user_id AS id,last_seen_at AS "lastSeen" FROM chat_presence WHERE user_id = ANY(${userIds})`);
  const now = Date.now();
  const out: Record<number, any> = {};
  for (const row of (result.rows || []) as any[]) {
    const seen = new Date(row.lastSeen).getTime();
    out[Number(row.id)] = { lastSeen: row.lastSeen, isOnline: now - seen < 90000 };
  }
  return out;
}


export async function getMutualFriends(userId: number, otherId: number) {
  await ensureChatTables();
  const result = await db.execute(sql`SELECT u.id,u.username FROM friends a JOIN friends b ON b.friend_id=a.friend_id JOIN users u ON u.id=a.friend_id WHERE a.user_id=${userId} AND b.user_id=${otherId} AND a.status='accepted' AND b.status='accepted' AND u.id<>${userId} AND u.id<>${otherId} ORDER BY u.username LIMIT 50`);
  return result.rows || [];
}
export async function logChatModeration(actorId:number,targetId:number,action:string,reason:string) {
  await ensureChatTables();
  await db.execute(sql`INSERT INTO chat_moderation_logs(actor_id,target_user_id,action,reason) VALUES(${actorId},${targetId},${action},${String(reason||'').slice(0,300)})`);
}
export async function getChatModerationLogs() {
  await ensureChatTables();
  const result=await db.execute(sql`SELECT l.id,l.action,l.reason,l.created_at AS "createdAt",a.username AS actor,t.username AS target FROM chat_moderation_logs l JOIN users a ON a.id=l.actor_id JOIN users t ON t.id=l.target_user_id ORDER BY l.created_at DESC LIMIT 200`);
  return result.rows||[];
}
export async function getChatReports() {
  await ensureChatTables();
  const result=await db.execute(sql`SELECT r.id,r.message_type AS "messageType",r.message_id AS "messageId",r.reason,r.status,r.created_at AS "createdAt",u.username AS reporter,t.username AS "reportedUser" FROM chat_reports r JOIN users u ON u.id=r.reporter_id LEFT JOIN users t ON t.id=r.reported_user_id ORDER BY r.created_at DESC LIMIT 200`);
  return result.rows||[];
}
export async function setChatReportStatus(reportId:number,status:string) {
  await ensureChatTables();
  await db.execute(sql`UPDATE chat_reports SET status=${status} WHERE id=${reportId}`);
}

export async function getActiveUsersForOwner() {
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT u.id, u.username, u.email, COALESCE(u.role, 'TSW User') as role,
           COALESCE(p.avatar, 'astronaut') as avatar,
           COALESCE(p.theme_color, '#5aa2ff') as "themeColor",
           cp.last_seen_at as "lastSeen"
    FROM users u
    LEFT JOIN profiles p ON p.user_id = u.id AND p.is_default = true
    LEFT JOIN chat_presence cp ON cp.user_id = u.id
    WHERE (u.password_hash IS NOT NULL OR COALESCE(u.role, '') = 'owner')
      AND u.email NOT LIKE '%@scramjet.local'
      AND u.email NOT LIKE '%@guest.tswv2.local'
      AND u.uid NOT LIKE 'guest_%'
      AND u.uid NOT LIKE 'system_%'
      AND u.username IS NOT NULL AND u.username != ''
    ORDER BY (cp.last_seen_at > NOW() - INTERVAL '90 seconds') DESC, cp.last_seen_at DESC NULLS LAST, u.username ASC;
  `);

  const now = Date.now();
  return (res.rows || []).map((r: any) => {
    const isOnline = !!r.lastSeen && (now - new Date(r.lastSeen).getTime() < 90000);
    return {
      id: r.id,
      username: r.username,
      email: r.email,
      role: r.role || 'TSW User',
      roles: parseRoles(r.role),
      avatar: r.avatar || 'astronaut',
      themeColor: r.themeColor || '#5aa2ff',
      lastSeen: r.lastSeen || null,
      isOnline,
      online: isOnline,
    };
  });
}

export async function sendUserAlert(senderId: number, targetUserId: number, message: string) {
  await ensureChatTables();
  const cleanMsg = filterProfanity((message || '').trim()).slice(0, 1000);
  if (!cleanMsg) {
    throw new Error('Alert message cannot be empty.');
  }

  // Verify target user exists
  const targetUser = await getUserById(targetUserId);
  if (!targetUser) {
    throw new Error('Target user does not exist.');
  }

  // Check presence
  const pres = await db.execute(sql`
    SELECT last_seen_at FROM chat_presence WHERE user_id = ${targetUserId} LIMIT 1;
  `);
  const lastSeen = pres.rows?.[0]?.last_seen_at as string | number | Date | null | undefined;
  const isOnline = !!lastSeen && (Date.now() - new Date(lastSeen).getTime() < 90000);

  // If user is offline, DO NOT silently report delivered!
  if (!isOnline) {
    return {
      success: false,
      delivered: false,
      error: `User @${targetUser.username} is currently offline. Alerts can only be delivered to active users.`
    };
  }

  const ins = await db.execute(sql`
    INSERT INTO user_alerts (target_user_id, sender_id, message, delivered, read)
    VALUES (${targetUserId}, ${senderId}, ${cleanMsg}, true, false)
    RETURNING id, created_at;
  `);

  const alertRow = (ins.rows || [])[0] as any;
  return {
    success: true,
    delivered: true,
    alertId: alertRow?.id,
    targetUsername: targetUser.username,
    createdAt: alertRow?.created_at,
    message: `Alert successfully delivered to @${targetUser.username}!`
  };
}

export async function getPendingUserAlerts(userId: number) {
  await ensureChatTables();
  const res = await db.execute(sql`
    SELECT a.id, a.message, a.created_at as "createdAt", u.username as sender
    FROM user_alerts a
    JOIN users u ON u.id = a.sender_id
    WHERE a.target_user_id = ${userId} AND a.read = false
    ORDER BY a.created_at ASC
    LIMIT 10;
  `);

  const alerts = (res.rows || []).map((r: any) => ({
    id: r.id,
    message: r.message,
    sender: r.sender || 'Alex Dalbey (Owner)',
    createdAt: r.createdAt
  }));

  // Mark pending alerts as delivered
  if (alerts.length > 0) {
    const ids = alerts.map((a: any) => a.id);
    await db.execute(sql`
      UPDATE user_alerts
      SET delivered = true
      WHERE id = ANY(${ids});
    `);
  }

  return alerts;
}

export async function dismissUserAlert(userId: number, alertId: number) {
  await ensureChatTables();
  await db.execute(sql`
    UPDATE user_alerts
    SET read = true
    WHERE id = ${alertId} AND target_user_id = ${userId};
  `);
  return { success: true };
}

export async function ensureSiteSettingsTable() {
  // Provisioned via Drizzle schema (src/db/schema.ts); avoid runtime DDL.
  return;
}

export async function getMessageMetaForWs(type: 'dm' | 'public', messageId: number): Promise<{ channel?: string; senderId?: number; receiverId?: number } | null> {
  await ensureChatTables();
  if (type === 'public') {
    const rows = await db.select({ channel: publicMessages.channel }).from(publicMessages).where(eq(publicMessages.id, messageId)).limit(1);
    return rows[0] ? { channel: rows[0].channel } : null;
  }
  const rows = await db.select({ senderId: messages.senderId, receiverId: messages.receiverId }).from(messages).where(eq(messages.id, messageId)).limit(1);
  return rows[0] ? { senderId: rows[0].senderId, receiverId: rows[0].receiverId } : null;
}

export async function ensureWorkspaceSyncTable() {
  // Provisioned via Drizzle schema (src/db/schema.ts); avoid runtime DDL.
  return;
}

export interface WorkspaceSyncPayload {
  notes?: string;
  codeBuffers?: Record<string, any> | null;
  pinnedApps?: Record<string, string> | null;
}

const ALLOWED_PIN_SLOTS = new Set(['gnm', 'log', 'chat', 'ai', 'music']);
const ALLOWED_PIN_APPS = new Set(['code-lab', 'notes', 'timer', 'studio', 'screen-cloak', 'vm']);
const ALLOWED_CODE_LANGS = ['js', 'ts', 'python', 'markdown', 'svg', 'json'] as const;

export function sanitizePinnedApps(raw: unknown): Record<string, string> {
  let obj: any = raw;
  if (typeof obj === 'string') {
    try { obj = JSON.parse(obj); } catch { obj = {}; }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return {};
  const out: Record<string, string> = {};
  const usedApps = new Set<string>();
  for (const slot of Object.keys(obj)) {
    if (!ALLOWED_PIN_SLOTS.has(slot)) continue;
    const appId = typeof obj[slot] === 'string' ? obj[slot].trim() : '';
    if (!ALLOWED_PIN_APPS.has(appId) || usedApps.has(appId)) continue;
    out[slot] = appId;
    usedApps.add(appId);
  }
  return out;
}

export function sanitizeCodeBuffers(raw: unknown): Record<string, any> | null {
  let obj: any = raw;
  if (typeof obj === 'string') {
    try { obj = JSON.parse(obj); } catch { obj = null; }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  const out: Record<string, any> = {};
  let hasAny = false;
  if (obj.web && typeof obj.web === 'object' && !Array.isArray(obj.web)) {
    const webObj: Record<string, string> = {};
    for (const sub of ['html', 'css', 'js'] as const) {
      if (typeof obj.web[sub] === 'string') {
        webObj[sub] = obj.web[sub];
        hasAny = true;
      }
    }
    if (Object.keys(webObj).length > 0) out.web = webObj;
  }
  for (const lang of ALLOWED_CODE_LANGS) {
    if (typeof obj[lang] === 'string') {
      out[lang] = obj[lang];
      hasAny = true;
    }
  }
  return hasAny ? out : {};
}

export async function getWorkspaceSync(userId: number) {
  await ensureWorkspaceSyncTable();
  const rows = await db
    .select({
      notes: userWorkspaceSync.notes,
      codeBuffers: userWorkspaceSync.codeBuffers,
      pinnedApps: userWorkspaceSync.pinnedApps,
      updatedAt: userWorkspaceSync.updatedAt,
    })
    .from(userWorkspaceSync)
    .where(eq(userWorkspaceSync.userId, userId))
    .limit(1);
  if (!rows.length) {
    return {
      hasSaved: false,
      notes: '',
      codeBuffers: null,
      pinnedApps: {},
      updatedAt: null as string | null,
    };
  }
  const row = rows[0];
  let parsedBuffers: Record<string, any> | null = null;
  try {
    const tmp = JSON.parse(row.codeBuffers || '{}');
    if (tmp && typeof tmp === 'object' && Object.keys(tmp).length > 0) {
      parsedBuffers = sanitizeCodeBuffers(tmp);
    }
  } catch {}
  return {
    hasSaved: true,
    notes: typeof row.notes === 'string' ? row.notes : '',
    codeBuffers: parsedBuffers,
    pinnedApps: sanitizePinnedApps(row.pinnedApps),
    updatedAt: row.updatedAt ? new Date(row.updatedAt).toISOString() : null,
  };
}

export async function saveWorkspaceSync(userId: number, patch: WorkspaceSyncPayload) {
  await ensureWorkspaceSyncTable();
  const current = await getWorkspaceSync(userId);

  let nextNotes = current.notes;
  if (patch.notes !== undefined) {
    const str = typeof patch.notes === 'string' ? patch.notes : String(patch.notes ?? '');
    if (str.length > 200_000) {
      const err: any = new Error('Notes exceed the 200,000 character cloud limit.');
      err.httpStatus = 413;
      throw err;
    }
    nextNotes = str;
  }

  let nextCodeBuffersStr = current.codeBuffers ? JSON.stringify(current.codeBuffers) : '{}';
  let nextCodeBuffersObj = current.codeBuffers;
  if (patch.codeBuffers !== undefined) {
    const cleanBuffers = patch.codeBuffers === null ? {} : (sanitizeCodeBuffers(patch.codeBuffers) || {});
    const serialized = JSON.stringify(cleanBuffers);
    if (serialized.length > 350_000) {
      const err: any = new Error('Code Lab buffers exceed the 350 KB cloud limit.');
      err.httpStatus = 413;
      throw err;
    }
    nextCodeBuffersStr = serialized;
    nextCodeBuffersObj = Object.keys(cleanBuffers).length > 0 ? cleanBuffers : null;
  }

  let nextPinnedAppsStr = JSON.stringify(current.pinnedApps || {});
  let nextPinnedAppsObj = current.pinnedApps || {};
  if (patch.pinnedApps !== undefined) {
    const cleanPins = sanitizePinnedApps(patch.pinnedApps || {});
    const serialized = JSON.stringify(cleanPins);
    if (serialized.length > 8_000) {
      const err: any = new Error('Pinned apps configuration is too large.');
      err.httpStatus = 413;
      throw err;
    }
    nextPinnedAppsStr = serialized;
    nextPinnedAppsObj = cleanPins;
  }

  const now = new Date();
  await db
    .insert(userWorkspaceSync)
    .values({
      userId,
      notes: nextNotes,
      codeBuffers: nextCodeBuffersStr,
      pinnedApps: nextPinnedAppsStr,
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: userWorkspaceSync.userId,
      set: {
        notes: nextNotes,
        codeBuffers: nextCodeBuffersStr,
        pinnedApps: nextPinnedAppsStr,
        updatedAt: now,
      },
    });

  return {
    hasSaved: true,
    notes: nextNotes,
    codeBuffers: nextCodeBuffersObj,
    pinnedApps: nextPinnedAppsObj,
    updatedAt: now.toISOString(),
  };
}

const BROWSING_ACTIVITY_SETTING_KEY = 'account_browsing_activity';
export type BrowsingCategory = 'nsfw' | 'games' | 'school' | 'social' | 'general';

export interface BrowsingActivityEntry {
  id: string;
  userId: number;
  username: string;
  query: string;
  url: string;
  category: BrowsingCategory;
  blockedVip: boolean;
  at: string;
}

export interface BrowsingActivityFilterOptions {
  search?: string;
  category?: string;
  username?: string;
  day?: string;
  limit?: number;
  offset?: number;
}

const GAMES_CATEGORY_RE = /\b(roblox|minecraft|fortnite|valorant|steam|steamcommunity|steampowered|poki|crazygames|coolmath|coolmathgames|hoodamath|cork7|itch\.io|itchio|twitch|xbox|playstation|nintendo|chess\.com|lichess|geoguessr|blooket|gimkit|kahoot|unblocked|arcade|fnf|friday\s+night\s+funkin|geometry\s+dash|slope\s+game|retro\s+bowl|brawl\s+stars|clash\s+royale|clash\s+of\s+clans|terraria|gta|grand\s+theft\s+auto|call\s+of\s+duty|apex\s+legends|league\s+of\s+legends|overwatch|among\s+us|pokemon|pokedex|epicgames|epic\s+games|ign\.com|gamestop|speedrun|miniclip|newgrounds|armor\s+games|kongregate|krunker|shell\s+shockers|1v1\.lol|subway\s+surfers|cookie\s+clicker|bitlife|stardew|undertale|fnaf|five\s+nights|hollow\s+knight|elden\s+ring|zelda|mario|sonic|tetris|wordle|skribbl|agar\.io|slither\.io|diep\.io|osu!|game|games|gaming|gamer|play\s+online|walkthrough|cheats|mods)\b/i;

const SCHOOL_CATEGORY_RE = /(\.edu(?:\/|$|\b)|\b(classroom\.google|google\s+classroom|canvas|instructure|schoology|clever\.com|khan\s*academy|khanacademy|desmos|quizlet|wikipedia|britannica|wolfram\s*alpha|wolframalpha|docs\.google|slides\.google|sheets\.google|drive\.google|grammarly|duolingo|ixl\.com|edpuzzle|brainpop|collegeboard|sparknotes|cliffsnotes|symbolab|photomath|mathway|chegg|coursehero|quizizz|nearpod|padlet|peardeck|study\.com|ck12|pbslearning|scholastic|merriam-webster|dictionary|thesaurus|translate\.google|google\s+scholar|scholar\.google|jstor|pubmed|homework|algebra|calculus|geometry|trigonometry|biology|chemistry|physics|geography|history\s+of|world\s+history|us\s+history|literature|essay|worksheet|textbook|bibliography|citation|mla\s+format|apa\s+format|study\s+guide|flashcards|math\s+problem|science\s+project|periodic\s+table|equation|formula|theorem|quiz|exam|test\s+prep|sat\s+prep|act\s+prep|ap\s+class|school|classwork|syllabus|rubric)\b)/i;

const SOCIAL_CATEGORY_RE = /\b(youtube|youtu\.be|tiktok|instagram|snapchat|discord|reddit|twitter|x\.com|facebook|threads\.net|pinterest|spotify|soundcloud|apple\s+music|music\.youtube|netflix|hulu|disneyplus|disney\+|crunchyroll|hbomax|max\.com|primevideo|imdb|letterboxd|vimeo|dailymotion|tumblr|whatsapp|telegram|messenger|bluesky|bsky\.app|bandcamp|genius\.com|lyrics|music|song|album|playlist|podcast|movie|movies|trailer|anime|episode|season|watch\s+online|stream|streaming|memes|meme|reels|shorts|vlog|youtuber|influencer|livestream)\b/i;

export function classifyBrowsingCategory(query: string, url: string, blockedVip = false): BrowsingCategory {
  if (blockedVip) return 'nsfw';
  const combined = `${String(query || '')} ${String(url || '')}`.toLowerCase();
  if (/\b(nsfw|18\+|rta-5042)\b/i.test(combined)) return 'nsfw';
  if (GAMES_CATEGORY_RE.test(combined)) return 'games';
  if (SCHOOL_CATEGORY_RE.test(combined)) return 'school';
  if (SOCIAL_CATEGORY_RE.test(combined)) return 'social';
  return 'general';
}

let browsingTableReadyPromise: Promise<void> | null = null;

async function ensureBrowsingActivityTable(): Promise<void> {
  if (browsingTableReadyPromise) return browsingTableReadyPromise;
  browsingTableReadyPromise = (async () => {
    // Table is provisioned via Drizzle schema (src/db/schema.ts); verify read access once
    await db.execute(sql`SELECT 1 FROM browsing_activity_logs LIMIT 1;`);

    // One-time migration from legacy site_settings JSON array so zero existing logs are lost
    try {
      await ensureSiteSettingsTable();
      const rows = await db
        .select({ value: siteSettings.value })
        .from(siteSettings)
        .where(eq(siteSettings.key, BROWSING_ACTIVITY_SETTING_KEY))
        .limit(1);
      const raw = rows[0]?.value;
      if (raw && raw !== '[]' && raw !== 'migrated') {
        const legacy = JSON.parse(raw);
        if (Array.isArray(legacy) && legacy.length > 0) {
          for (const item of legacy) {
            if (!item || typeof item !== 'object') continue;
            const id = String(item.id || crypto.randomBytes(6).toString('hex')).slice(0, 32);
            const userId = Number(item.userId) || null;
            const username = String(item.username || 'Voyager').slice(0, 40);
            const q = String(item.query || item.url || '').trim().slice(0, 220);
            const u = String(item.url || item.query || '').trim().slice(0, 320);
            if (!q && !u) continue;
            const blockedVip = !!item.blockedVip;
            const category = classifyBrowsingCategory(q, u, blockedVip);
            const atIso = item.at && !Number.isNaN(Date.parse(String(item.at)))
              ? new Date(String(item.at)).toISOString()
              : new Date().toISOString();
            await db.execute(sql`
              INSERT INTO browsing_activity_logs (id, user_id, username, query, url, category, blocked_vip, created_at)
              VALUES (${id}, ${userId}, ${username}, ${q}, ${u}, ${category}, ${blockedVip}, ${atIso}::timestamptz)
              ON CONFLICT (id) DO NOTHING;
            `);
          }
        }
        await db.execute(sql`
          INSERT INTO site_settings (key, value, updated_at)
          VALUES (${BROWSING_ACTIVITY_SETTING_KEY}, 'migrated', NOW())
          ON CONFLICT (key) DO UPDATE SET value = 'migrated', updated_at = NOW();
        `);
      }
    } catch (migErr) {
      console.error('Legacy browsing activity migration warning:', migErr);
    }
  })().catch((err) => {
    browsingTableReadyPromise = null;
    throw err;
  });
  return browsingTableReadyPromise;
}

export async function recordUserBrowsingActivity(
  userId: number,
  username: string,
  query: string,
  url: string,
  blockedVip = false
) {
  const cleanQuery = String(query || '').trim().slice(0, 220);
  const cleanUrl = String(url || '').trim().slice(0, 320);
  if (!cleanQuery && !cleanUrl) return;
  await ensureBrowsingActivityTable();

  const finalQuery = cleanQuery || cleanUrl;
  const finalUrl = cleanUrl || cleanQuery;
  const cleanUser = String(username || 'Voyager').slice(0, 40);
  const category = classifyBrowsingCategory(finalQuery, finalUrl, !!blockedVip);

  // Deduplicate immediate identical consecutive hit by same user within 5 seconds
  const recentRes: any = await db.execute(sql`
    SELECT query, url, created_at
    FROM browsing_activity_logs
    WHERE user_id = ${userId}
    ORDER BY created_at DESC
    LIMIT 1;
  `);
  const recentRows = Array.isArray(recentRes) ? recentRes : (recentRes?.rows || []);
  const head = recentRows[0];
  if (
    head &&
    head.url === finalUrl &&
    head.query === finalQuery &&
    Date.now() - Date.parse(String(head.created_at)) < 5000
  ) {
    return;
  }

  const id = crypto.randomBytes(8).toString('hex');
  await db.execute(sql`
    INSERT INTO browsing_activity_logs (id, user_id, username, query, url, category, blocked_vip, created_at)
    VALUES (${id}, ${userId}, ${cleanUser}, ${finalQuery}, ${finalUrl}, ${category}, ${!!blockedVip}, NOW());
  `);
}

function buildBrowsingWhereClause(opts: {
  search?: string;
  category?: string;
  username?: string;
  day?: string;
  includeCategory?: boolean;
}) {
  const parts: any[] = [sql`TRUE`];
  const cleanUser = String(opts.username || '').trim().replace(/^@+/, '');
  if (cleanUser) {
    parts.push(sql`lower(username) = lower(${cleanUser})`);
  }
  const cleanDay = String(opts.day || '').trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(cleanDay)) {
    parts.push(sql`TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') = ${cleanDay}`);
  }
  if (opts.includeCategory !== false) {
    const cleanCat = String(opts.category || 'all').trim().toLowerCase();
    if (cleanCat === 'nsfw') {
      parts.push(sql`(category = 'nsfw' OR blocked_vip = TRUE)`);
    } else if (['games', 'school', 'social', 'general'].includes(cleanCat)) {
      parts.push(sql`category = ${cleanCat}`);
    }
  }
  const q = String(opts.search || '').trim();
  if (q) {
    const pattern = `%${q.replace(/[%_\\]/g, '\\$&')}%`;
    parts.push(sql`(username ILIKE ${pattern} ESCAPE '\\' OR query ILIKE ${pattern} ESCAPE '\\' OR url ILIKE ${pattern} ESCAPE '\\')`);
  }
  return parts.reduce((acc, cur, idx) => (idx === 0 ? cur : sql`${acc} AND ${cur}`));
}

export async function getOwnerBrowsingActivity(
  optionsOrSearch: BrowsingActivityFilterOptions | string = {},
  legacyLimit = 150
) {
  await ensureBrowsingActivityTable();
  const opts: BrowsingActivityFilterOptions =
    typeof optionsOrSearch === 'string'
      ? { search: optionsOrSearch, limit: legacyLimit }
      : (optionsOrSearch || {});

  const cap = Math.max(1, Math.min(1000, Number(opts.limit) || 200));
  const offset = Math.max(0, Number(opts.offset) || 0);

  const whereFull = buildBrowsingWhereClause({ ...opts, includeCategory: true });
  const whereNoCat = buildBrowsingWhereClause({ ...opts, includeCategory: false });
  const whereForDays = buildBrowsingWhereClause({
    search: opts.search,
    category: opts.category,
    username: opts.username,
    includeCategory: true,
  });

  const [entriesRes, filteredCountRes, totalCountRes, catCountsRes, usersRes, allRegisteredUsers, dailyRes]: any[] =
    await Promise.all([
      db.execute(sql`
        SELECT id, user_id, username, query, url, category, blocked_vip, created_at
        FROM browsing_activity_logs
        WHERE ${whereFull}
        ORDER BY created_at DESC
        LIMIT ${cap} OFFSET ${offset};
      `),
      db.execute(sql`
        SELECT COUNT(*)::int AS cnt
        FROM browsing_activity_logs
        WHERE ${whereFull};
      `),
      db.execute(sql`
        SELECT COUNT(*)::int AS cnt
        FROM browsing_activity_logs;
      `),
      db.execute(sql`
        SELECT
          COUNT(*)::int AS all_cnt,
          COUNT(*) FILTER (WHERE category = 'nsfw' OR blocked_vip = TRUE)::int AS nsfw_cnt,
          COUNT(*) FILTER (WHERE category = 'games')::int AS games_cnt,
          COUNT(*) FILTER (WHERE category = 'school')::int AS school_cnt,
          COUNT(*) FILTER (WHERE category = 'social')::int AS social_cnt,
          COUNT(*) FILTER (WHERE category = 'general' AND blocked_vip = FALSE)::int AS general_cnt
        FROM browsing_activity_logs
        WHERE ${whereNoCat};
      `),
      db.execute(sql`
        SELECT
          MAX(user_id) AS user_id,
          username,
          COUNT(*)::int AS cnt,
          COUNT(*) FILTER (WHERE category = 'nsfw' OR blocked_vip = TRUE)::int AS nsfw_cnt,
          MAX(created_at) AS last_at
        FROM browsing_activity_logs
        GROUP BY username
        ORDER BY cnt DESC, username ASC
        LIMIT 500;
      `),
      db
        .select({ id: users.id, username: users.username })
        .from(users)
        .where(sql`${users.passwordHash} IS NOT NULL AND ${users.username} IS NOT NULL`)
        .limit(500),
      db.execute(sql`
        SELECT
          TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
          COUNT(*)::int AS cnt,
          COUNT(*) FILTER (WHERE category = 'nsfw' OR blocked_vip = TRUE)::int AS nsfw_cnt,
          COUNT(DISTINCT lower(username))::int AS unique_users
        FROM browsing_activity_logs
        WHERE ${whereForDays}
        GROUP BY day
        ORDER BY day DESC
        LIMIT 60;
      `),
    ]);

  const toRows = (r: any) => (Array.isArray(r) ? r : (r?.rows || []));

  const entries: BrowsingActivityEntry[] = toRows(entriesRes).map((row: any) => ({
    id: String(row.id),
    userId: Number(row.user_id) || 0,
    username: String(row.username || 'User'),
    query: String(row.query || ''),
    url: String(row.url || ''),
    category: (row.blocked_vip ? 'nsfw' : (row.category || 'general')) as BrowsingCategory,
    blockedVip: !!row.blocked_vip,
    at: row.created_at ? new Date(row.created_at).toISOString() : new Date().toISOString(),
  }));

  const filteredTotal = Number(toRows(filteredCountRes)[0]?.cnt || 0);
  const total = Number(toRows(totalCountRes)[0]?.cnt || 0);

  const cRow = toRows(catCountsRes)[0] || {};
  const categoryCounts = {
    all: Number(cRow.all_cnt || 0),
    nsfw: Number(cRow.nsfw_cnt || 0),
    games: Number(cRow.games_cnt || 0),
    school: Number(cRow.school_cnt || 0),
    social: Number(cRow.social_cnt || 0),
    general: Number(cRow.general_cnt || 0),
  };

  // Merge logged users + registered users so owner can search & select any user
  const userMap = new Map<string, { userId: number; username: string; count: number; nsfwCount: number }>();
  for (const row of toRows(usersRes)) {
    const uname = String(row.username || '').trim();
    if (!uname) continue;
    const key = uname.toLowerCase();
    const existing = userMap.get(key);
    if (existing) {
      existing.count += Number(row.cnt || 0);
      existing.nsfwCount += Number(row.nsfw_cnt || 0);
    } else {
      userMap.set(key, {
        userId: Number(row.user_id) || 0,
        username: uname,
        count: Number(row.cnt || 0),
        nsfwCount: Number(row.nsfw_cnt || 0),
      });
    }
  }
  for (const reg of allRegisteredUsers || []) {
    const uname = String(reg.username || '').trim();
    if (!uname) continue;
    const key = uname.toLowerCase();
    if (!userMap.has(key)) {
      userMap.set(key, {
        userId: Number(reg.id) || 0,
        username: uname,
        count: 0,
        nsfwCount: 0,
      });
    }
  }
  const userOptions = Array.from(userMap.values()).sort((a, b) =>
    b.count !== a.count ? b.count - a.count : a.username.localeCompare(b.username)
  );

  const dailyStats = toRows(dailyRes)
    .map((row: any) => ({
      day: String(row.day || ''),
      count: Number(row.cnt || 0),
      nsfwCount: Number(row.nsfw_cnt || 0),
      uniqueUsers: Number(row.unique_users || 0),
    }))
    .filter((d: any) => d.day)
    .reverse(); // chronological oldest -> newest for chart rendering

  let peakDay: { day: string; count: number; nsfwCount: number; uniqueUsers: number } | null = null;
  for (const d of dailyStats) {
    if (!peakDay || d.count > peakDay.count) {
      peakDay = d;
    }
  }

  return {
    total,
    filteredTotal,
    hasMore: offset + entries.length < filteredTotal,
    entries,
    categoryCounts,
    users: userOptions,
    dailyStats,
    peakDay,
  };
}

export async function clearUserBrowsingActivity(userId: number) {
  await ensureBrowsingActivityTable();
  await db.execute(sql`DELETE FROM browsing_activity_logs WHERE user_id = ${userId};`);
}

export async function clearAllBrowsingActivity() {
  await ensureBrowsingActivityTable();
  await db.execute(sql`DELETE FROM browsing_activity_logs;`);
  try {
    await ensureSiteSettingsTable();
    await db.execute(sql`
      INSERT INTO site_settings (key, value, updated_at)
      VALUES (${BROWSING_ACTIVITY_SETTING_KEY}, 'migrated', NOW())
      ON CONFLICT (key) DO UPDATE SET value = 'migrated', updated_at = NOW();
    `);
  } catch {}
  return { success: true };
}

export async function getUserDataSummary(userId: number) {
  await ensureBrowsingActivityTable().catch(() => {});
  const [userRows, userProfiles, workspace, lookupCountRes]: any[] = await Promise.all([
    db.select({ id: users.id, username: users.username, role: users.role, createdAt: users.createdAt })
      .from(users).where(eq(users.id, userId)).limit(1),
    getUserProfiles(userId),
    getWorkspaceSync(userId).catch(() => ({ hasSaved: false, notes: '', codeBuffers: null, pinnedApps: {}, updatedAt: null })),
    db.execute(sql`SELECT COUNT(*)::int AS cnt FROM browsing_activity_logs WHERE user_id = ${userId};`).catch(() => ({ rows: [{ cnt: 0 }] })),
  ]);

  const u = userRows[0];
  if (!u) throw new Error('Account not found.');

  const active = userProfiles.find(p => p.isDefault) || userProfiles[0] || null;
  let shortcutsCount = 0;
  let hasCustomAvatar = false;
  let hasCustomBanner = false;
  if (active) {
    try {
      const sc = typeof active.shortcuts === 'string' ? JSON.parse(active.shortcuts) : active.shortcuts;
      if (Array.isArray(sc)) shortcutsCount = sc.length;
    } catch {}
    try {
      const prefs = typeof active.preferences === 'string' ? JSON.parse(active.preferences) : (active.preferences || {});
      hasCustomAvatar = !!(prefs && typeof prefs.profilePicture === 'string' && prefs.profilePicture.length > 0);
      hasCustomBanner = !!(prefs && typeof prefs.profileBanner === 'string' && prefs.profileBanner.length > 0);
    } catch {}
  }

  const codeBufferCount = workspace.codeBuffers ? Object.keys(workspace.codeBuffers).length : 0;
  const pinnedAppsCount = workspace.pinnedApps ? Object.values(workspace.pinnedApps).filter(Boolean).length : 0;
  const countRows = Array.isArray(lookupCountRes) ? lookupCountRes : (lookupCountRes?.rows || []);
  const recentLookupsCount = Number(countRows[0]?.cnt || 0);

  return {
    account: {
      username: u.username || 'Voyager',
      role: u.role || 'TSW User',
      createdAt: u.createdAt ? new Date(u.createdAt).toISOString() : null,
    },
    profile: {
      displayName: active?.name || u.username || 'Voyager',
      shortcutsCount,
      hasCustomAvatar,
      hasCustomBanner,
    },
    workspace: {
      notesChars: workspace.notes ? workspace.notes.length : 0,
      codeBufferCount,
      pinnedAppsCount,
    },
    recentLookupsCount,
  };
}

export async function resetUserDataKeepProfile(userId: number) {
  const userRows = await db.select({ id: users.id, username: users.username, role: users.role })
    .from(users).where(eq(users.id, userId)).limit(1);
  const u = userRows[0];
  if (!u) throw new Error('Account not found.');

  const starterShortcuts = [
    { name: 'YouTube', url: 'https://www.youtube.com' },
    { name: 'TikTok', url: 'https://www.tiktok.com' },
    { name: 'Geforce Now', url: 'https://play.geforcenow.com' },
    { name: 'Roblox', url: 'https://www.roblox.com' },
    { name: 'Twitch', url: 'https://www.twitch.tv' },
    { name: 'Snapchat', url: 'https://www.snapchat.com' },
    { name: 'Instagram', url: 'https://www.instagram.com' },
    { name: 'Discord', url: 'https://discord.com/app' },
    { name: 'GTA 5', url: 'gta5://options' },
    { name: 'Movies', url: 'https://sflix.to' },
  ];

  await db.update(profiles)
    .set({
      name: u.username || 'Voyager',
      avatar: 'astronaut',
      themeColor: '#5aa2ff',
      bio: '',
      shortcuts: JSON.stringify(starterShortcuts),
      preferences: '{}',
      updatedAt: new Date(),
    })
    .where(eq(profiles.userId, userId));

  try {
    await ensureWorkspaceSyncTable();
    await db.delete(userWorkspaceSync).where(eq(userWorkspaceSync.userId, userId));
  } catch (err) {
    console.error('Failed to clear workspace sync during data reset:', err);
  }

  await clearUserBrowsingActivity(userId).catch(() => {});
  invalidatePublicMessagesCache();
  const freshProfiles = await getUserProfiles(userId);
  return { success: true, profiles: freshProfiles };
}

/* ===================== Expiring & Per-User VIP Codes ===================== */
const VIP_DEFAULT_CODE_SETTING_KEY = 'vip_default_code_enabled';
const VIP_DEFAULT_CODE_HASH_HEX = '03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4';
const VIP_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function normalizeVipCodeInput(raw: string): string {
  return String(raw || '').trim().toUpperCase();
}

function hashVipCode(normalized: string): string {
  return crypto.createHash('sha256').update(normalized).digest('hex');
}

function timingSafeHexEquals(hexA: string, hexB: string): boolean {
  if (!hexA || !hexB || hexA.length !== hexB.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(hexA, 'hex'), Buffer.from(hexB, 'hex'));
  } catch {
    return false;
  }
}

function generateVipCodeString(): string {
  const bytes = crypto.randomBytes(8);
  let part1 = '';
  let part2 = '';
  for (let i = 0; i < 4; i++) {
    part1 += VIP_CODE_ALPHABET[bytes[i] % VIP_CODE_ALPHABET.length];
    part2 += VIP_CODE_ALPHABET[bytes[i + 4] % VIP_CODE_ALPHABET.length];
  }
  return `TSW-${part1}-${part2}`;
}

function computeVipCodeStatus(row: {
  revokedAt?: Date | string | null;
  expiresAt?: Date | string | null;
  maxUses: number;
  usesCount: number;
}): 'active' | 'used' | 'expired' | 'revoked' {
  if (row.revokedAt) return 'revoked';
  if (row.expiresAt && new Date(row.expiresAt).getTime() <= Date.now()) return 'expired';
  if (row.maxUses > 0 && row.usesCount >= row.maxUses) return 'used';
  return 'active';
}

export async function getVipDefaultCodeEnabled(): Promise<boolean> {
  try {
    await ensureSiteSettingsTable();
    const rows = await db
      .select({ value: siteSettings.value })
      .from(siteSettings)
      .where(eq(siteSettings.key, VIP_DEFAULT_CODE_SETTING_KEY))
      .limit(1);
    if (!rows.length) return true; // Keep default code enabled unless owner explicitly disables it
    const raw = String(rows[0]?.value || '').trim().toLowerCase();
    return raw !== 'false' && raw !== '0' && raw !== 'off';
  } catch {
    return true;
  }
}

export async function setVipDefaultCodeEnabled(enabled: boolean): Promise<boolean> {
  await ensureSiteSettingsTable();
  const val = enabled ? 'true' : 'false';
  await db.execute(sql`
    INSERT INTO site_settings (key, value, updated_at)
    VALUES (${VIP_DEFAULT_CODE_SETTING_KEY}, ${val}, NOW())
    ON CONFLICT (key) DO UPDATE SET value = ${val}, updated_at = NOW();
  `);
  return enabled;
}

export async function listVipCodes() {
  const [rows, defaultCodeEnabled] = await Promise.all([
    db.select().from(vipCodes).orderBy(desc(vipCodes.createdAt)).limit(300),
    getVipDefaultCodeEnabled(),
  ]);
  const mapped = rows.map((r) => ({
    id: r.id,
    code: r.codePlain,
    label: r.label || '',
    boundUserId: r.boundUserId ?? null,
    boundUsername: r.boundUsername || '',
    lockToUser: !!r.lockToUser,
    maxUses: Number(r.maxUses ?? 1),
    usesCount: Number(r.usesCount ?? 0),
    expiresAt: r.expiresAt ? new Date(r.expiresAt).toISOString() : null,
    revokedAt: r.revokedAt ? new Date(r.revokedAt).toISOString() : null,
    lastUsedAt: r.lastUsedAt ? new Date(r.lastUsedAt).toISOString() : null,
    createdAt: r.createdAt ? new Date(r.createdAt).toISOString() : new Date().toISOString(),
    status: computeVipCodeStatus(r),
  }));
  const activeCount = mapped.filter((c) => c.status === 'active').length;
  return {
    defaultCodeEnabled,
    activeCount,
    totalCount: mapped.length,
    codes: mapped,
  };
}

export async function createVipCode(opts: {
  createdByUserId?: number | null;
  duration?: string;
  maxUses?: number;
  lockToUser?: boolean;
  customCode?: string;
  label?: string;
}) {
  const customRaw = normalizeVipCodeInput(opts.customCode || '');
  let codePlain = '';
  if (customRaw) {
    if (customRaw.length < 3 || customRaw.length > 32 || !/^[A-Z0-9_-]+$/.test(customRaw)) {
      throw new Error('Custom code must be 3-32 letters, numbers, dashes, or underscores.');
    }
    codePlain = customRaw;
  } else {
    codePlain = generateVipCodeString();
  }

  const codeHash = hashVipCode(codePlain);
  if (timingSafeHexEquals(codeHash, VIP_DEFAULT_CODE_HASH_HEX)) {
    throw new Error('That code is reserved as the built-in default code.');
  }

  const dur = String(opts.duration || '7d').toLowerCase();
  let expiresAt: Date | null = null;
  const now = Date.now();
  if (dur === '24h') expiresAt = new Date(now + 24 * 60 * 60 * 1000);
  else if (dur === '7d') expiresAt = new Date(now + 7 * 24 * 60 * 60 * 1000);
  else if (dur === '30d') expiresAt = new Date(now + 30 * 24 * 60 * 60 * 1000);
  else if (dur === 'lifetime' || dur === 'never' || dur === 'none') expiresAt = null;
  else expiresAt = new Date(now + 7 * 24 * 60 * 60 * 1000);

  let maxUses = Number.isFinite(Number(opts.maxUses)) ? Math.floor(Number(opts.maxUses)) : 1;
  if (maxUses < 0) maxUses = 0;
  if (maxUses > 1000) maxUses = 1000;

  const lockToUser = opts.lockToUser !== false;
  const label = String(opts.label || '').trim().slice(0, 80);

  const inserted = await db
    .insert(vipCodes)
    .values({
      codeHash,
      codePlain,
      label,
      createdByUserId: opts.createdByUserId ?? null,
      boundUserId: null,
      boundUsername: '',
      lockToUser,
      maxUses,
      usesCount: 0,
      expiresAt,
      revokedAt: null,
      lastUsedAt: null,
    })
    .returning();

  const row = inserted[0];
  return {
    id: row.id,
    code: row.codePlain,
    label: row.label || '',
    boundUserId: row.boundUserId ?? null,
    boundUsername: row.boundUsername || '',
    lockToUser: !!row.lockToUser,
    maxUses: Number(row.maxUses ?? 1),
    usesCount: Number(row.usesCount ?? 0),
    expiresAt: row.expiresAt ? new Date(row.expiresAt).toISOString() : null,
    revokedAt: null,
    lastUsedAt: null,
    createdAt: row.createdAt ? new Date(row.createdAt).toISOString() : new Date().toISOString(),
    status: computeVipCodeStatus(row),
  };
}

export async function setVipCodeRevoked(id: number, revoked: boolean) {
  const updated = await db
    .update(vipCodes)
    .set({ revokedAt: revoked ? new Date() : null })
    .where(eq(vipCodes.id, id))
    .returning();
  if (!updated.length) throw new Error('VIP code not found.');
  const r = updated[0];
  return {
    id: r.id,
    status: computeVipCodeStatus(r),
    revokedAt: r.revokedAt ? new Date(r.revokedAt).toISOString() : null,
  };
}

export async function deleteVipCodeById(id: number) {
  const deleted = await db.delete(vipCodes).where(eq(vipCodes.id, id)).returning({ id: vipCodes.id });
  if (!deleted.length) throw new Error('VIP code not found.');
  return { id: deleted[0].id };
}

export async function verifyAndRedeemVipCode(opts: {
  rawCode: string;
  user?: { id: number; username?: string | null; email?: string | null } | null;
}) {
  const normalized = normalizeVipCodeInput(opts.rawCode);
  if (!normalized || normalized.length > 64) {
    return { ok: false, reason: 'invalid', message: 'Invalid access code.' };
  }

  const candidateHash = hashVipCode(normalized);

  // 1. Check built-in default code (enabled by default unless owner disables it)
  if (timingSafeHexEquals(candidateHash, VIP_DEFAULT_CODE_HASH_HEX)) {
    const defaultEnabled = await getVipDefaultCodeEnabled();
    if (defaultEnabled) {
      return { ok: true, isDefault: true, message: 'Code accepted. Loading page...' };
    }
    return { ok: false, reason: 'disabled', message: 'Default access code is disabled.' };
  }

  // 2. Check generated VIP codes in Cloud SQL
  const rows = await db
    .select()
    .from(vipCodes)
    .where(eq(vipCodes.codeHash, candidateHash))
    .limit(1);

  if (!rows.length) {
    return { ok: false, reason: 'invalid', message: 'Invalid access code.' };
  }

  const row = rows[0];
  if (row.revokedAt) {
    return { ok: false, reason: 'revoked', message: 'This access code has been revoked.' };
  }
  if (row.expiresAt && new Date(row.expiresAt).getTime() <= Date.now()) {
    return { ok: false, reason: 'expired', message: 'This access code has expired.' };
  }

  // If already bound to a signed-in user and lockToUser is enabled
  if (row.lockToUser && row.boundUserId != null) {
    if (opts.user && Number(opts.user.id) === Number(row.boundUserId)) {
      await db
        .update(vipCodes)
        .set({ lastUsedAt: new Date() })
        .where(eq(vipCodes.id, row.id));
      return {
        ok: true,
        isDefault: false,
        message: 'VIP unlocked for your account.',
        expiresAt: row.expiresAt ? new Date(row.expiresAt).toISOString() : null,
      };
    }
    return { ok: false, reason: 'locked', message: 'This code is locked to another account.' };
  }

  // Check usage limit
  if (row.maxUses > 0 && row.usesCount >= row.maxUses) {
    return { ok: false, reason: 'exhausted', message: 'This access code has already been used.' };
  }

  // Redeem and bind if signed in + lockToUser
  const nextUses = Number(row.usesCount || 0) + 1;
  const shouldBind = !!row.lockToUser && row.boundUserId == null && !!opts.user?.id;
  await db
    .update(vipCodes)
    .set({
      usesCount: nextUses,
      lastUsedAt: new Date(),
      ...(shouldBind
        ? {
            boundUserId: opts.user!.id,
            boundUsername: String(opts.user!.username || opts.user!.email || '').slice(0, 64),
          }
        : {}),
    })
    .where(eq(vipCodes.id, row.id));

  return {
    ok: true,
    isDefault: false,
    message: 'Code accepted. Loading page...',
    expiresAt: row.expiresAt ? new Date(row.expiresAt).toISOString() : null,
  };
}




