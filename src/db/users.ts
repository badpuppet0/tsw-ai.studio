import crypto from 'node:crypto';
import { db } from './index.ts';
import { users, profiles, friends, messages, publicMessages, userSessions, siteSettings, userWorkspaceSync } from './schema.ts';
import { eq, and, desc, sql } from 'drizzle-orm';


const ENV_AUTH_SECRET = (process.env.AUTH_SECRET || process.env.SESSION_SECRET || '').trim();
const AUTH_SECRET = ENV_AUTH_SECRET.length >= 32
  ? ENV_AUTH_SECRET
  : crypto.randomBytes(32).toString('hex');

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

let sessionsTableReady = false;
let sessionsTablePromise: Promise<void> | null = null;

export async function ensureUserSessionsTable() {
  if (sessionsTableReady) return;
  if (!sessionsTablePromise) {
    sessionsTablePromise = (async () => {
      try {
        const chk: any = await db.execute(sql`SELECT to_regclass('public.user_sessions') AS tbl;`);
        const rows = Array.isArray(chk) ? chk : (chk?.rows || []);
        if (rows[0]?.tbl) {
          sessionsTableReady = true;
          return;
        }
      } catch {
        // Fall through to DDL attempt if check fails
      }
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS user_sessions (
          id text PRIMARY KEY,
          user_id integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          label text NOT NULL DEFAULT 'Web Browser',
          ip_hint text NOT NULL DEFAULT '',
          created_at timestamptz NOT NULL DEFAULT NOW(),
          last_active_at timestamptz NOT NULL DEFAULT NOW(),
          revoked_at timestamptz
        );
      `);
      await db.execute(sql`
        CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id, revoked_at);
      `);
      sessionsTableReady = true;
    })().catch((err) => {
      sessionsTablePromise = null;
      throw err;
    });
  }
  await sessionsTablePromise;
}

export function createSessionToken(userId: number, username: string, jti?: string): string {
  const payloadObj: Record<string, any> = {
    userId,
    username,
    exp: Date.now() + 30 * 24 * 60 * 60 * 1000
  };
  if (jti) payloadObj.jti = jti;
  const payload = JSON.stringify(payloadObj);
  const b64 = Buffer.from(payload).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(b64).digest('base64url');
  return `${b64}.${sig}`;
}

export function verifySessionToken(token: string): { userId: number; username: string; jti: string | null } | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [b64, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(b64).digest('base64url');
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
  await ensureUserSessionsTable();
  const jti = 'ses_' + crypto.randomBytes(12).toString('hex');
  const label = parseDeviceLabel(ctx?.userAgent);
  const ipHint = formatIpHint(ctx?.ip);
  await db.insert(userSessions).values({
    id: jti,
    userId,
    label,
    ipHint,
  });
  const token = createSessionToken(userId, username, jti);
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
  const parsed = verifySessionToken(token);
  if (!parsed) return null;
  if (!parsed.jti) {
    // Legacy token before session table rollout: still valid while non-expired
    return parsed;
  }
  const now = Date.now();
  const cached = sessionValidationCache.get(parsed.jti);
  if (cached && cached.expiresAt > now) {
    if (!cached.valid || cached.userId !== parsed.userId) return null;
    const lastTouched = sessionTouchCache.get(parsed.jti) || 0;
    if (now - lastTouched > 60000) {
      sessionTouchCache.set(parsed.jti, now);
      db.update(userSessions).set({ lastActiveAt: new Date() }).where(eq(userSessions.id, parsed.jti)).catch(() => {});
    }
    return parsed;
  }

  await ensureUserSessionsTable();
  const rows = await db.select({
    id: userSessions.id,
    userId: userSessions.userId,
    revokedAt: userSessions.revokedAt,
  }).from(userSessions).where(eq(userSessions.id, parsed.jti)).limit(1);

  const valid = rows.length > 0 && rows[0].revokedAt === null && rows[0].userId === parsed.userId;
  if (sessionValidationCache.size > 1000) sessionValidationCache.clear();
  sessionValidationCache.set(parsed.jti, {
    valid,
    userId: parsed.userId,
    expiresAt: now + SESSION_CACHE_TTL_MS,
  });

  if (!valid) {
    return null;
  }
  const lastTouched = sessionTouchCache.get(parsed.jti) || 0;
  if (now - lastTouched > 60000) {
    sessionTouchCache.set(parsed.jti, now);
    db.update(userSessions).set({ lastActiveAt: new Date() }).where(eq(userSessions.id, parsed.jti)).catch(() => {});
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
  const parsed = verifySessionToken(token);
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
  const hasEmail = isRealEmailAddress(u?.email);

  const badges: UserBadge[] = [
    {
      id: 'early_member',
      label: 'Early Member',
      description: 'Joined TSW v2 during early release',
      icon: 'early',
      unlocked: isEarly,
    },
    {
      id: 'verified_email',
      label: 'Verified Email',
      description: 'Linked a personal email address',
      icon: 'email',
      unlocked: hasEmail,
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
  const cleanUsername = username.trim();
  if (cleanUsername.length < 3) {
    throw new Error('Username must be at least 3 characters long');
  }
  if (!password || password.length < 4) {
    throw new Error('Password must be at least 4 characters long');
  }

  // Check existing username
  const existing = await db.select().from(users).where(sql`lower(${users.username}) = lower(${cleanUsername})`);
  if (existing.length > 0) {
    throw new Error('Username is already taken. Please choose another.');
  }

  const cleanEmailInput = (email || '').trim();
  if (cleanEmailInput && !isValidEmailFormat(cleanEmailInput)) {
    throw new Error('Please enter a valid email address or leave email blank.');
  }
  if (cleanEmailInput) {
    const existingEmail = await db.select({ id: users.id }).from(users).where(sql`lower(${users.email}) = lower(${cleanEmailInput})`).limit(1);
    if (existingEmail.length > 0) {
      throw new Error('An account with that email already exists.');
    }
  }

  const userEmail = cleanEmailInput || `${cleanUsername.toLowerCase()}@tswv2.local`;
  const uid = 'usr_' + crypto.randomBytes(8).toString('hex');
  const passwordHash = hashPassword(password);
  // Never grant privileged roles based on user-controlled signup fields.
  const role = 'TSW User';

  const inserted = await db.insert(users).values({
    uid,
    username: cleanUsername,
    passwordHash,
    email: userEmail,
    role,
  }).returning();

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
    token: session.token,
    isNewAccount: true,
  };
}

export async function loginUser(username: string, password: string, sessionCtx?: SessionContext) {
  const cleanUsername = username.trim();
  if (!cleanUsername || !password) {
    throw new Error('Username and password are required');
  }

  const existing = await db.select().from(users)
    .where(sql`lower(${users.username}) = lower(${cleanUsername}) OR lower(${users.email}) = lower(${cleanUsername})`);

  if (existing.length === 0 || !existing[0].passwordHash) {
    throw new Error('Invalid username or password');
  }

  const user = existing[0];
  const isValid = verifyPassword(password, user.passwordHash as string);
  if (!isValid) {
    throw new Error('Invalid username or password');
  }

  const userProfiles = await getUserProfiles(user.id);
  let activeProfile = userProfiles.find(p => p.isDefault) || userProfiles[0];
  if (!activeProfile) {
    activeProfile = await createProfile(user.id, {
      name: user.username || 'Voyager',
      avatar: userHasRole(user, 'owner') ? 'crown' : 'astronaut',
      themeColor: '#5aa2ff',
      bio: userHasRole(user, 'owner') ? 'TSW Creator & Owner' : 'Explorer of the cosmos',
      isDefault: true
    });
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
  const res = await db.select({
    id: users.id,
    username: users.username,
    email: users.email,
    role: users.role,
    createdAt: users.createdAt,
  }).from(users).where(eq(users.id, userId));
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
    return await db.select().from(profiles).where(eq(profiles.userId, userId)).orderBy(desc(profiles.isDefault), desc(profiles.createdAt));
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
  const targetUserRows = await db.select().from(users).where(sql`lower(${users.username}) = lower(${cleanTarget})`);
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

export async function getDirectMessages(userId: number, friendId: number) {
  await ensureChatTables();
  // Mark incoming messages from friend as read
  await db.update(messages)
    .set({ isRead: true })
    .where(and(eq(messages.senderId, friendId), eq(messages.receiverId, userId), eq(messages.isRead, false)));

  const rows = await db.select().from(messages).where(
    sql`(${messages.senderId} = ${userId} AND ${messages.receiverId} = ${friendId}) OR (${messages.senderId} = ${friendId} AND ${messages.receiverId} = ${userId})`
  ).orderBy(messages.createdAt);

  return rows.map(m => ({
    id: m.id,
    senderId: m.senderId,
    receiverId: m.receiverId,
    content: m.content,
    isRead: m.isRead,
    createdAt: m.createdAt,
    isMe: m.senderId === userId,
  }));
}

export async function sendDirectMessage(senderId: number, receiverId: number, content: string) {
  const moderation = await getUserModerationState(senderId);
  if (moderation.banned) throw new Error('Your account is banned from TSW chat.');
  if (moderation.dmTimeoutUntil && new Date(moderation.dmTimeoutUntil).getTime() > Date.now()) {
    throw new Error('You are timed out from direct messages until ' + new Date(moderation.dmTimeoutUntil).toLocaleString());
  }
  await ensureChatTables();
  const clean = filterProfanity(content.trim());
  if (!clean) throw new Error('Message content cannot be empty');

  const rec = await getUserById(receiverId);
  if (!rec) throw new Error('Recipient user not found');

  const inserted = await db.insert(messages).values({
    senderId,
    receiverId,
    content: clean,
  }).returning();

  const msg = inserted[0];
  return {
    id: msg.id,
    senderId: msg.senderId,
    receiverId: msg.receiverId,
    content: msg.content,
    createdAt: msg.createdAt,
    isMe: true,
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
  const clean = filterProfanity(content.trim());
  if (!clean) throw new Error('Content cannot be empty');
  const rows = await db.update(messages).set({ content: clean }).where(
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
    content: row ? row.content : clean,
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

const publicMessagesCache = new Map<string, { items: any[]; expiresAt: number }>();
const PUBLIC_CACHE_TTL_MS = 1500;

export function invalidatePublicMessagesCache(channel?: string) {
  if (channel) publicMessagesCache.delete(channel);
  else publicMessagesCache.clear();
}

export async function getPublicMessages(channel: string) {
  const normalized = String(channel || '').trim().toLowerCase();
  const cleanChannel = ['chat-1', 'chat-2', 'announcements'].includes(normalized) ? normalized : 'chat-1';

  const now = Date.now();
  const cached = publicMessagesCache.get(cleanChannel);
  if (cached && cached.expiresAt > now) {
    return cached.items;
  }

  const res = await db.execute(sql`
    SELECT * FROM (
      SELECT pm.id, pm.channel, pm.user_id as "userId", pm.content, pm.created_at as "createdAt",
             COALESCE(u.username, 'Guest') as username,
             COALESCE(u.role, 'TSW User') as role,
             COALESCE(p.avatar, 'astronaut') as avatar,
             COALESCE(p.theme_color, '#5aa2ff') as "themeColor",
             COALESCE(p.preferences, '{}') as "profilePreferences"
      FROM public_messages pm
      LEFT JOIN users u ON u.id = pm.user_id
      LEFT JOIN LATERAL (
        SELECT avatar, theme_color, preferences
        FROM profiles
        WHERE user_id = u.id
        ORDER BY is_default DESC, id ASC
        LIMIT 1
      ) p ON true
      WHERE pm.channel = ${cleanChannel}
      ORDER BY pm.created_at DESC, pm.id DESC
      LIMIT 200
    ) latest
    ORDER BY latest."createdAt" ASC, latest.id ASC;
  `);

  const items = (res.rows || []).map((r: any) => {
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
  }; });

  publicMessagesCache.set(cleanChannel, { items, expiresAt: now + PUBLIC_CACHE_TTL_MS });
  return items;
}

export async function sendPublicMessage(channel: string, userId: number, content: string) {
  const moderation = await getUserModerationState(userId);
  if (moderation.banned) throw new Error('Your account is banned from TSW chat.');
  if (moderation.chatTimeoutUntil && new Date(moderation.chatTimeoutUntil).getTime() > Date.now()) {
    throw new Error('You are timed out from public chat until ' + new Date(moderation.chatTimeoutUntil).toLocaleString());
  }
  const normalized = String(channel || '').trim().toLowerCase();
  const cleanChannel = ['chat-1', 'chat-2', 'announcements'].includes(normalized) ? normalized : 'chat-1';
  const cleanContent = filterProfanity((content || '').trim());
  if (!cleanContent) {
    throw new Error('Message content cannot be empty');
  }

  // Enforce read-only for announcements channel
  if (cleanChannel === 'announcements') {
    const user = await getUserById(userId);
    const isOwner = user?.role === 'owner' || isUserAdmin(user);
    if (!isOwner) {
      throw new Error('Announcements is a read-only channel. Only the owner can post announcements.');
    }
  }

  const inserted = await db.insert(publicMessages).values({
    channel: cleanChannel,
    userId,
    content: cleanContent,
  }).returning();

  invalidatePublicMessagesCache(cleanChannel);
  const msg = inserted[0];
  const user = await getUserById(userId);
  const profilesList = await getUserProfiles(userId);
  const activeProfile = profilesList.find(p => p.isDefault) || profilesList[0];

  return {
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
  };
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
  invalidatePublicMessagesCache(row?.channel);
  return {
    success: true,
    id: row ? row.id : messageId,
    channel: row ? row.channel : null,
  };
}

export async function editPublicMessage(userId: number, messageId: number, content: string) {
  const clean = filterProfanity((content || '').trim());
  if (!clean) throw new Error('Message content cannot be empty');
  const rows = await db.update(publicMessages).set({ content: clean }).where(
    and(eq(publicMessages.id, messageId), eq(publicMessages.userId, userId))
  ).returning({
    id: publicMessages.id,
    channel: publicMessages.channel,
    content: publicMessages.content,
  });
  const row = rows[0] || null;
  invalidatePublicMessagesCache(row?.channel);
  return {
    success: true,
    id: row ? row.id : messageId,
    channel: row ? row.channel : null,
    content: row ? row.content : clean,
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
  const cleanChannel = ['chat-1', 'chat-2', 'announcements'].includes(channel) ? channel : 'chat-1';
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
  };
}



// Chat enhancements are temporarily disabled until their Drizzle schema
// migration is applied to the production database. Keep these safe fallbacks
// so optional chat UI polling cannot prevent message history from loading.
export async function toggleMessageReaction(userId: number, type: 'dm' | 'public', messageId: number, emoji: string) {
  await ensureChatTables();
  const cleanEmoji = String(emoji || '').trim().slice(0, 16);
  if (!cleanEmoji || !messageId) throw new Error('Choose a valid reaction.');
  const table = type === 'dm' ? 'messages' : 'public_messages';
  const owned = await db.execute(type === 'dm'
    ? sql`SELECT id FROM messages WHERE id = ${messageId} AND (sender_id = ${userId} OR receiver_id = ${userId}) LIMIT 1`
    : sql`SELECT id FROM public_messages WHERE id = ${messageId} LIMIT 1`);
  if (!owned.rows?.length) throw new Error('Message not found.');
  const existing = await db.execute(sql`SELECT id FROM chat_message_reactions WHERE message_type = ${type} AND message_id = ${messageId} AND user_id = ${userId} AND emoji = ${cleanEmoji} LIMIT 1`);
  if (existing.rows?.length) {
    await db.execute(sql`DELETE FROM chat_message_reactions WHERE id = ${(existing.rows[0] as any).id}`);
  } else {
    await db.execute(sql`INSERT INTO chat_message_reactions (message_type,message_id,user_id,emoji) VALUES (${type},${messageId},${userId},${cleanEmoji}) ON CONFLICT DO NOTHING`);
  }
  const result = await db.execute(sql`SELECT emoji, count(*)::int AS count, bool_or(user_id = ${userId}) AS mine FROM chat_message_reactions WHERE message_type = ${type} AND message_id = ${messageId} GROUP BY emoji ORDER BY emoji`);
  return result.rows || [];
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

export type AdsProvider = 'adsense' | 'adsterra' | 'custom_script' | 'sponsor';

export interface AdsConfig {
  enabled: boolean;
  provider: AdsProvider;
  adsenseClient: string;
  adsenseHomeSlot: string;
  adsenseAppsSlot: string;
  adsenseAutoAds: boolean;
  bannerScriptUrl: string;
  bannerKey: string;
  bannerWidth: number;
  bannerHeight: number;
  nativeScriptUrl: string;
  nativeContainerId: string;
  sponsorTitle: string;
  sponsorBody: string;
  sponsorUrl: string;
  sponsorCta: string;
  showOnHome: boolean;
  showOnApps: boolean;
  hideForStaff: boolean;
  adsTxt: string;
}

const DEFAULT_ADS_CONFIG: AdsConfig = {
  enabled: true,
  provider: 'adsense',
  adsenseClient: (process.env.ADSENSE_CLIENT_ID || 'ca-pub-2213947555561870').trim(),
  adsenseHomeSlot: (process.env.ADSENSE_HOME_SLOT || '').trim(),
  adsenseAppsSlot: (process.env.ADSENSE_APPS_SLOT || '').trim(),
  adsenseAutoAds: true,
  bannerScriptUrl: (process.env.ADSTERRA_BANNER_URL || '').trim(),
  bannerKey: (process.env.ADSTERRA_BANNER_KEY || '').trim(),
  bannerWidth: 728,
  bannerHeight: 90,
  nativeScriptUrl: '',
  nativeContainerId: '',
  sponsorTitle: '',
  sponsorBody: '',
  sponsorUrl: '',
  sponsorCta: 'Learn More',
  showOnHome: true,
  showOnApps: true,
  hideForStaff: false,
  adsTxt: 'google.com, pub-2213947555561870, DIRECT, f08c47fec0942fa0',
};

function sanitizeHttpsUrl(raw: unknown, maxLen = 500): string {
  const s = String(raw ?? '').trim().slice(0, maxLen);
  if (!s) return '';
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:') return '';
    return u.toString();
  } catch {
    return '';
  }
}

function sanitizeIdentifier(raw: unknown, pattern: RegExp, maxLen = 80): string {
  const s = String(raw ?? '').trim().slice(0, maxLen);
  return pattern.test(s) ? s : '';
}

export function sanitizeAdsConfig(input: Partial<AdsConfig> | Record<string, any>): AdsConfig {
  const src = input && typeof input === 'object' ? input : {};
  const allowedProviders: AdsProvider[] = ['adsense', 'adsterra', 'custom_script', 'sponsor'];
  const provider: AdsProvider = allowedProviders.includes(src.provider as AdsProvider)
    ? (src.provider as AdsProvider)
    : 'adsense';

  const rawClient = String(src.adsenseClient ?? '').trim();
  const normalizedClient = rawClient && /^pub-\d{10,20}$/.test(rawClient) ? `ca-${rawClient}` : rawClient;
  const adsenseClient = sanitizeIdentifier(normalizedClient, /^ca-pub-\d{10,20}$/, 32);
  const adsenseHomeSlot = sanitizeIdentifier(src.adsenseHomeSlot, /^\d{6,18}$/, 24);
  const adsenseAppsSlot = sanitizeIdentifier(src.adsenseAppsSlot, /^\d{6,18}$/, 24);

  const bannerWidth = Math.min(970, Math.max(160, Number(src.bannerWidth) || 728));
  const bannerHeight = Math.min(280, Math.max(50, Number(src.bannerHeight) || 90));

  const adsTxtLines = String(src.adsTxt ?? '')
    .split(/\r?\n/)
    .map((line) => line.replace(/[^\x20-\x7E]/g, '').trim())
    .filter(Boolean)
    .slice(0, 64);

  return {
    enabled: Boolean(src.enabled),
    provider,
    adsenseClient,
    adsenseHomeSlot,
    adsenseAppsSlot,
    adsenseAutoAds: Boolean(src.adsenseAutoAds),
    bannerScriptUrl: sanitizeHttpsUrl(src.bannerScriptUrl),
    bannerKey: sanitizeIdentifier(src.bannerKey, /^[a-zA-Z0-9_-]{8,80}$/, 80),
    bannerWidth,
    bannerHeight,
    nativeScriptUrl: sanitizeHttpsUrl(src.nativeScriptUrl),
    nativeContainerId: sanitizeIdentifier(src.nativeContainerId, /^[a-zA-Z0-9_-]{4,80}$/, 80),
    sponsorTitle: String(src.sponsorTitle ?? '').trim().slice(0, 80),
    sponsorBody: String(src.sponsorBody ?? '').trim().slice(0, 160),
    sponsorUrl: sanitizeHttpsUrl(src.sponsorUrl),
    sponsorCta: (String(src.sponsorCta ?? '').trim().slice(0, 28) || 'Visit Sponsor'),
    showOnHome: src.showOnHome !== undefined ? Boolean(src.showOnHome) : true,
    showOnApps: src.showOnApps !== undefined ? Boolean(src.showOnApps) : true,
    hideForStaff: Boolean(src.hideForStaff),
    adsTxt: adsTxtLines.join('\n'),
  };
}

let siteSettingsReady = false;
let siteSettingsPromise: Promise<void> | null = null;
let adsConfigCache: { value: AdsConfig; expiresAt: number } | null = null;
const ADS_CONFIG_CACHE_TTL_MS = 30 * 1000;

export async function ensureSiteSettingsTable() {
  if (siteSettingsReady) return;
  if (!siteSettingsPromise) {
    siteSettingsPromise = (async () => {
      try {
        const chk: any = await db.execute(sql`SELECT to_regclass('public.site_settings') AS tbl;`);
        const rows = Array.isArray(chk) ? chk : (chk?.rows || []);
        if (rows[0]?.tbl) {
          siteSettingsReady = true;
          return;
        }
      } catch {}
      try {
        await db.execute(sql`
          CREATE TABLE IF NOT EXISTS site_settings (
            key text PRIMARY KEY,
            value text NOT NULL DEFAULT '{}',
            updated_at timestamptz NOT NULL DEFAULT NOW()
          );
        `);
        siteSettingsReady = true;
      } catch {
        siteSettingsReady = false;
      }
    })().finally(() => {
      if (!siteSettingsReady) siteSettingsPromise = null;
    });
  }
  await siteSettingsPromise;
}

export async function getAdsConfig(): Promise<AdsConfig> {
  const now = Date.now();
  if (adsConfigCache && adsConfigCache.expiresAt > now) {
    return adsConfigCache.value;
  }
  await ensureSiteSettingsTable();
  try {
    const rows = await db
      .select({ value: siteSettings.value })
      .from(siteSettings)
      .where(eq(siteSettings.key, 'ads_config'))
      .limit(1);
    const rawVal = rows[0]?.value;
    let parsed: Record<string, any> | null = null;
    if (typeof rawVal === 'string') {
      parsed = JSON.parse(rawVal);
    } else if (rawVal && typeof rawVal === 'object') {
      parsed = rawVal as Record<string, any>;
    }
    const merged = parsed
      ? sanitizeAdsConfig({ ...DEFAULT_ADS_CONFIG, ...parsed })
      : sanitizeAdsConfig(DEFAULT_ADS_CONFIG);
    adsConfigCache = { value: merged, expiresAt: now + ADS_CONFIG_CACHE_TTL_MS };
    return merged;
  } catch {
    return sanitizeAdsConfig(DEFAULT_ADS_CONFIG);
  }
}

export async function saveAdsConfig(input: Partial<AdsConfig> | Record<string, any>): Promise<AdsConfig> {
  await ensureSiteSettingsTable();
  const clean = sanitizeAdsConfig(input);
  const serialized = JSON.stringify(clean);
  await db
    .insert(siteSettings)
    .values({
      key: 'ads_config',
      value: serialized,
      updatedAt: new Date(),
    })
    .onConflictDoUpdate({
      target: siteSettings.key,
      set: {
        value: serialized,
        updatedAt: new Date(),
      },
    });
  adsConfigCache = { value: clean, expiresAt: Date.now() + ADS_CONFIG_CACHE_TTL_MS };
  return clean;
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

let workspaceSyncReady = false;
let workspaceSyncPromise: Promise<void> | null = null;

export async function ensureWorkspaceSyncTable() {
  if (workspaceSyncReady) return;
  if (!workspaceSyncPromise) {
    workspaceSyncPromise = (async () => {
      try {
        const chk: any = await db.execute(sql`SELECT to_regclass('public.user_workspace_sync') AS tbl;`);
        const rows = Array.isArray(chk) ? chk : (chk?.rows || []);
        if (rows[0]?.tbl) {
          workspaceSyncReady = true;
          return;
        }
      } catch {}
      try {
        await db.execute(sql`
          CREATE TABLE IF NOT EXISTS user_workspace_sync (
            user_id integer PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            notes text NOT NULL DEFAULT '',
            code_buffers text NOT NULL DEFAULT '{}',
            pinned_apps text NOT NULL DEFAULT '{}',
            updated_at timestamptz NOT NULL DEFAULT NOW()
          );
        `);
        workspaceSyncReady = true;
      } catch {
        workspaceSyncReady = false;
      }
    })().finally(() => {
      if (!workspaceSyncReady) workspaceSyncPromise = null;
    });
  }
  await workspaceSyncPromise;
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


