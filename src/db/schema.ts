import { relations } from 'drizzle-orm';
import { boolean, integer, pgTable, primaryKey, serial, text, timestamp, uniqueIndex } from 'drizzle-orm/pg-core';

// Define the 'users' table linking to user auth or guest UID
export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(), // Auth UID or client identifier
  username: text('username'),
  passwordHash: text('password_hash'),
  email: text('email').notNull(),
  role: text('role').default('TSW User').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Define the 'profiles' table for user profiles
export const profiles = pgTable('profiles', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  avatar: text('avatar').default('astronaut').notNull(),
  themeColor: text('theme_color').default('#5aa2ff').notNull(),
  bio: text('bio').default('').notNull(),
  shortcuts: text('shortcuts').default('[]').notNull(),
  preferences: text('preferences').default('{}').notNull(),
  isDefault: boolean('is_default').default(false).notNull(),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Define the 'friends' table
export const friends = pgTable('friends', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  friendId: integer('friend_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  status: text('status').default('accepted').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
}, (t) => ({
  userFriendUnique: uniqueIndex('idx_friends_user_friend').on(t.userId, t.friendId),
}));

// Define the 'messages' table for private direct messages
export const messages = pgTable('messages', {
  id: serial('id').primaryKey(),
  senderId: integer('sender_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  receiverId: integer('receiver_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  content: text('content').notNull(),
  isRead: boolean('is_read').default(false).notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Define the 'public_messages' table for public channels (chat-1, chat-2, media, announcements)
export const publicMessages = pgTable('public_messages', {
  id: serial('id').primaryKey(),
  channel: text('channel').notNull(), // 'chat-1' | 'chat-2' | 'media' | 'announcements'
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  content: text('content').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Define the 'chat_media' table for images uploaded strictly in #media
export const chatMedia = pgTable('chat_media', {
  id: text('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
  channel: text('channel').default('media').notNull(),
  mimeType: text('mime_type').notNull(),
  dataBase64: text('data_base64').notNull(),
  sizeBytes: integer('size_bytes').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'chat_presence' table
export const chatPresence = pgTable('chat_presence', {
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).primaryKey(),
  lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'chat_typing' table
export const chatTyping = pgTable('chat_typing', {
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  chatType: text('chat_type').notNull(),
  contextId: text('context_id').notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
}, (t) => ({
  pk: primaryKey({ columns: [t.userId, t.chatType, t.contextId] }),
}));

// Define the 'user_alerts' table for owner direct broadcasts
export const userAlerts = pgTable('user_alerts', {
  id: serial('id').primaryKey(),
  targetUserId: integer('target_user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  senderId: integer('sender_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  message: text('message').notNull(),
  delivered: boolean('delivered').default(false).notNull(),
  read: boolean('read').default(false).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'chat_message_reactions' table
export const chatMessageReactions = pgTable('chat_message_reactions', {
  id: serial('id').primaryKey(),
  messageType: text('message_type').notNull(),
  messageId: integer('message_id').notNull(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  emoji: text('emoji').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'chat_reports' table
export const chatReports = pgTable('chat_reports', {
  id: serial('id').primaryKey(),
  reporterId: integer('reporter_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  reportedUserId: integer('reported_user_id').references(() => users.id, { onDelete: 'set null' }),
  messageType: text('message_type'),
  messageId: integer('message_id'),
  reason: text('reason').notNull(),
  details: text('details').default(''),
  status: text('status').default('open').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'chat_moderation_logs' table
export const chatModerationLogs = pgTable('chat_moderation_logs', {
  id: serial('id').primaryKey(),
  actorId: integer('actor_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  targetUserId: integer('target_user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  action: text('action').notNull(),
  reason: text('reason').default(''),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'user_sessions' table for active login session management
export const userSessions = pgTable('user_sessions', {
  id: text('id').primaryKey(), // jti / session identifier embedded in token
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  label: text('label').default('Web Browser').notNull(),
  ipHint: text('ip_hint').default('').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  lastActiveAt: timestamp('last_active_at', { withTimezone: true }).defaultNow().notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
});

// Define the 'site_settings' table for global owner-managed configuration (e.g. ads_config)
export const siteSettings = pgTable('site_settings', {
  key: text('key').primaryKey(),
  value: text('value').default('{}').notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'user_workspace_sync' table for cloud-synced notes, Code Lab buffers, and pinned apps
export const userWorkspaceSync = pgTable('user_workspace_sync', {
  userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }).primaryKey(),
  notes: text('notes').default('').notNull(),
  codeBuffers: text('code_buffers').default('{}').notNull(),
  pinnedApps: text('pinned_apps').default('{}').notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'browsing_activity_logs' table for full categorized signed-in proxy search history
export const browsingActivityLogs = pgTable('browsing_activity_logs', {
  id: text('id').primaryKey(),
  userId: integer('user_id'),
  username: text('username').notNull(),
  query: text('query').notNull(),
  url: text('url').notNull(),
  category: text('category').default('general').notNull(),
  blockedVip: boolean('blocked_vip').default(false).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Define the 'vip_codes' table for expiring, limited-use, and per-user VIP access codes
export const vipCodes = pgTable('vip_codes', {
  id: serial('id').primaryKey(),
  codeHash: text('code_hash').notNull().unique(),
  codePlain: text('code_plain').notNull(),
  label: text('label').default('').notNull(),
  createdByUserId: integer('created_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  boundUserId: integer('bound_user_id').references(() => users.id, { onDelete: 'set null' }),
  boundUsername: text('bound_username').default('').notNull(),
  lockToUser: boolean('lock_to_user').default(true).notNull(),
  maxUses: integer('max_uses').default(1).notNull(), // 0 = unlimited
  usesCount: integer('uses_count').default(0).notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// Relations
export const usersRelations = relations(users, ({ many }) => ({
  profiles: many(profiles),
  friends: many(friends, { relationName: 'userFriends' }),
  sentMessages: many(messages, { relationName: 'sentMessages' }),
  receivedMessages: many(messages, { relationName: 'receivedMessages' }),
  publicMessages: many(publicMessages),
  sessions: many(userSessions),
}));

export const userSessionsRelations = relations(userSessions, ({ one }) => ({
  user: one(users, {
    fields: [userSessions.userId],
    references: [users.id],
  }),
}));

export const profilesRelations = relations(profiles, ({ one }) => ({
  user: one(users, {
    fields: [profiles.userId],
    references: [users.id],
  }),
}));

export const publicMessagesRelations = relations(publicMessages, ({ one }) => ({
  user: one(users, {
    fields: [publicMessages.userId],
    references: [users.id],
  }),
}));


