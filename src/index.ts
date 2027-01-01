// @ts-nocheck
import "dotenv/config";
import { createServer } from "node:http";
import net from "node:net";
import { promises as dnsPromises } from "node:dns";
import { createRequire } from "node:module";
import { readFileSync, statSync } from "node:fs";
import { gzipSync, brotliCompressSync, constants as zlibConstants } from "node:zlib";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "url";
import { hostname } from "node:os";
import { server as responseRelay, logging as relayLogging } from "@mercuryworkshop/wisp-js/server";
import Fastify from "fastify";
import fastifyStatic from "@fastify/static";
import { WebSocketServer, WebSocket } from "ws";

import { scramjetPath as responseEnginePath } from "@mercuryworkshop/scramjet/path";
import { isDatabaseQueryError } from "./db/index.ts";
import {
	getUserProfiles,
	createProfile,
	updateProfile,
	deleteProfile,
	signUpUser,
	loginUser,
	verifySessionToken,
	validateSessionToken,
	revokeCurrentSession,
	getActiveUserSessions,
	revokeSessionById,
	revokeOtherSessions,
	updateUserEmail,
	updateUserPassword,
	scheduleAccountDeletion,
	purgeExpiredAccountDeletions,
	getUserDataSummary,
	resetUserDataKeepProfile,
	recordUserBrowsingActivity,
	getOwnerBrowsingActivity,
	clearAllBrowsingActivity,
	computeUserBadges,
	isRealEmailAddress,
	ensureAuthSecret,
	ensureUserSessionsTable,
	getUserById,
	getUserModerationState,
	updateUserModerationState,
	searchUsers,
	addFriend,
	removeFriend,
	getFriendsList,
	getIncomingFriendRequests,
	acceptFriendRequest,
	declineFriendRequest,
	getDirectMessages,
	sendDirectMessage,
	deleteDirectMessage,
	editDirectMessage,
	getPublicMessages,
	getAllPublicMessages,
	sendPublicMessage,
	deletePublicMessage,
	editPublicMessage,
	isUserAdmin,
	getAdminMetrics,
	purgeExpiredPublicMessages,
	getOrCreateGuestUser,
	updateUserRole,
	getAllUsersForOwner,
	sendOfficialBotMessage,
	getUserProfileCard,
	updateUserBio,
	getAllMentionsList,
	getUnreadNotifications,
	toggleMessageReaction,
	updateChatPresence,
	updateChatTyping,
	getChatTyping,
	ensureChatTables,
	getMutualFriends,
	logChatModeration,
	getChatModerationLogs,
	getChatReports,
	setChatReportStatus,
	parseRoles,
	userHasRole,
	getActiveUsersForOwner,
	getDatabaseTableRecords,
	ensureSiteSettingsTable,
	getMessageMetaForWs,
	ensureWorkspaceSyncTable,
	getWorkspaceSync,
	saveWorkspaceSync,
	saveChatMedia,
	getChatMediaById,
	forwardChatMessage,
	getVipDefaultCodeEnabled,
	setVipDefaultCodeEnabled,
	listVipCodes,
	createVipCode,
	setVipCodeRevoked,
	deleteVipCodeById,
	verifyAndRedeemVipCode,
} from "./db/users.ts";
import { verifyAuth } from "./middleware/auth.ts";
import { GoogleGenAI, ThinkingLevel } from "@google/genai";
import { db } from "./db/index.ts";
import { sql } from "drizzle-orm";

const require = createRequire(import.meta.url);
const responseControllerPath = path.dirname(require.resolve("@mercuryworkshop/scramjet-controller"));
const responseUtilsPath = path.dirname(require.resolve("@mercuryworkshop/scramjet-utils"));
const responseTransportPath = path.dirname(require.resolve("@mercuryworkshop/libcurl-transport"));
const responseLibcurlJsPath = path.dirname(require.resolve("libcurl.js"));

const publicPath = fileURLToPath(new URL("../public/", import.meta.url));
const SERVER_BOOT_TIME = Date.now();
const APP_VERSION = "1.6.16";

// Server response relay configuration (tuned for low-latency streaming & high throughput)

relayLogging.set_level(relayLogging.NONE);
Object.assign(responseRelay.options, {
	allow_udp_streams: false,
	dns_result_order: "ipv4first",
	dns_ttl: 300_000, // wisp-js compares Date.now() ms against dns_ttl (default 120ms caused constant DNS re-lookups)
	allow_private_ips: false,
	allow_loopback_ips: false,
});
if (responseRelay.ServerStream) {
	responseRelay.ServerStream.buffer_size = 512;
}

const FAST_DNS_TTL_MS = 300_000;
const fastDnsCache = new Map<string, { address: string; expiresAt: number }>();
const fastDnsInFlight = new Map<string, Promise<string>>();

function isBlockedRelayIp(ip: string): boolean {
	if (!ip) return true;
	const clean = ip.replace(/^::ffff:/i, "").toLowerCase();
	if (clean === "::1" || clean === "::" || clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) return true;
	const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
	if (!m) return false;
	const a = Number(m[1]), b = Number(m[2]);
	if (a === 0 || a === 10 || a === 127) return true;
	if (a === 169 && b === 254) return true;
	if (a === 172 && b >= 16 && b <= 31) return true;
	if (a === 192 && b === 168) return true;
	if (a === 100 && b >= 64 && b <= 127) return true;
	return false;
}

async function resolveRelayHostFast(host: string): Promise<string> {
	const ipVer = net.isIP(host);
	if (ipVer === 4 || ipVer === 6) return host;
	const key = host.toLowerCase();
	const now = Date.now();
	const cached = fastDnsCache.get(key);
	if (cached && cached.expiresAt > now) return cached.address;
	const pending = fastDnsInFlight.get(key);
	if (pending) return pending;

	const lookupPromise = (async () => {
		try {
			const res = await dnsPromises.lookup(host, { family: 4, verbatim: false }).catch(() =>
				dnsPromises.lookup(host, { verbatim: false })
			);
			const addr = res?.address || host;
			if (fastDnsCache.size > 2000) {
				const oldest = fastDnsCache.keys().next().value;
				if (oldest) fastDnsCache.delete(oldest);
			}
			fastDnsCache.set(key, { address: addr, expiresAt: Date.now() + FAST_DNS_TTL_MS });
			return addr;
		} finally {
			fastDnsInFlight.delete(key);
		}
	})();
	fastDnsInFlight.set(key, lookupPromise);
	return lookupPromise;
}

class FastAsyncQueue {
	items: any[] = [];
	waiters: Array<(val: any) => void> = [];
	closed = false;
	max_size: number;
	constructor(maxSize = 512) {
		this.max_size = maxSize;
	}
	get size() {
		return this.items.length;
	}
	put(item: any) {
		if (this.closed) return;
		const waiter = this.waiters.shift();
		if (waiter) {
			waiter(item);
		} else {
			this.items.push(item);
		}
	}
	get() {
		if (this.items.length > 0) return Promise.resolve(this.items.shift());
		if (this.closed) return Promise.resolve(null);
		return new Promise((resolve) => {
			this.waiters.push(resolve);
		});
	}
	close() {
		if (this.closed) return;
		this.closed = true;
		while (this.waiters.length > 0) {
			const waiter = this.waiters.shift();
			if (waiter) waiter(null);
		}
	}
}

class FastTCPSocket {
	hostname: string;
	port: number;
	recv_buffer_size = 512;
	socket: net.Socket | null = null;
	paused = false;
	connected = false;
	data_queue = new FastAsyncQueue(512);

	constructor(host: string, port: number) {
		this.hostname = host;
		this.port = port;
	}
	async connect() {
		const ip = await resolveRelayHostFast(this.hostname);
		if (isBlockedRelayIp(ip)) {
			throw new Error("Blocked destination address");
		}
		await new Promise<void>((resolve, reject) => {
			let settled = false;
			const sock = new net.Socket({ readableHighWaterMark: 256 * 1024, writableHighWaterMark: 256 * 1024 });
			this.socket = sock;
			sock.setNoDelay(true);
			sock.setKeepAlive(true, 15_000);
			sock.setTimeout(30_000);
			sock.on("timeout", () => {
				if (!this.connected) {
					sock.destroy(new Error("Upstream TCP connect timeout"));
				}
			});
			sock.on("connect", () => {
				this.connected = true;
				sock.setTimeout(0);
				if (!settled) {
					settled = true;
					resolve();
				}
			});
			sock.on("data", (chunk) => {
				this.data_queue.put(chunk);
				if (this.data_queue.size >= this.recv_buffer_size && !this.paused) {
					sock.pause();
					this.paused = true;
				}
			});
			sock.on("close", (hadError) => {
				this.socket = null;
				if (!settled && (!this.connected || hadError)) {
					settled = true;
					reject(new Error("Upstream TCP connection closed"));
				}
				this.data_queue.close();
			});
			sock.on("error", (err) => {
				if (!settled && !this.connected) {
					settled = true;
					reject(err);
				}
			});
			sock.on("end", () => {
				if (this.socket) {
					this.socket.destroy();
					this.socket = null;
				}
			});
			sock.connect({ host: ip, port: this.port, autoSelectFamily: false });
		});
	}
	async recv() {
		return await this.data_queue.get();
	}
	async send(data: Uint8Array) {
		const sock = this.socket;
		if (!sock || sock.destroyed) return;
		if (sock.write(data)) return;
		await new Promise<void>((resolve) => {
			const done = () => {
				sock.off("drain", done);
				sock.off("close", done);
				sock.off("error", done);
				resolve();
			};
			sock.once("drain", done);
			sock.once("close", done);
			sock.once("error", done);
		});
	}
	async close() {
		if (!this.socket) return;
		try { this.socket.end(); } catch {}
		this.socket = null;
	}
	pause() {
		if (this.socket && this.data_queue.size >= this.recv_buffer_size && !this.paused) {
			this.socket.pause();
			this.paused = true;
		}
	}
	resume() {
		if (this.socket && this.paused && this.data_queue.size < this.recv_buffer_size / 2) {
			this.socket.resume();
			this.paused = false;
		}
	}
}

const VALID_PUBLIC_CHANNELS = new Set(["chat-1", "chat-2", "media", "announcements"]);
const chatWss = new WebSocketServer({ noServer: true, maxPayload: 32 * 1024 });

type WsClientState = {
	ws: WebSocket;
	userId: number | null;
	username: string;
	channel: string;
	dmFriendId: number | null;
	alive: boolean;
	typingSentAt: number;
	authSeq: number;
};

const wsClients = new Set<WsClientState>();
const wsUserSockets = new Map<number, Set<WsClientState>>();
const wsTypingMap = new Map<string, { userId: number; username: string; type: "public" | "dm"; contextId: string; expiresAt: number }>();

function wsSend(ws: WebSocket, payload: Record<string, any>) {
	if (!ws || ws.readyState !== WebSocket.OPEN) return;
	try {
		ws.send(JSON.stringify(payload));
	} catch {}
}

function wsSendToUser(userId: number, payload: Record<string, any>, excludeState?: WsClientState) {
	const set = wsUserSockets.get(Number(userId));
	if (!set || set.size === 0) return;
	for (const client of set) {
		if (excludeState && client === excludeState) continue;
		wsSend(client.ws, payload);
	}
}

function wsSendToUsers(userIds: number[], payload: Record<string, any>) {
	const seen = new Set<number>();
	for (const rawId of userIds) {
		const uid = Number(rawId);
		if (!Number.isInteger(uid) || uid <= 0 || seen.has(uid)) continue;
		seen.add(uid);
		wsSendToUser(uid, payload);
	}
}

function wsBroadcastPublic(channel: string, payload: Record<string, any>, onlySubscribed = false) {
	const clean = VALID_PUBLIC_CHANNELS.has(channel) ? channel : "chat-1";
	for (const client of wsClients) {
		if (!onlySubscribed || client.channel === clean) {
			wsSend(client.ws, payload);
		}
	}
}

function parseDmContextIds(contextId: string): [number, number] | null {
	const m = /^(\d+)-(\d+)$/.exec(String(contextId || ""));
	if (!m) return null;
	const a = Number(m[1]), b = Number(m[2]);
	if (!Number.isInteger(a) || !Number.isInteger(b) || a <= 0 || b <= 0) return null;
	return [a, b];
}

function getActiveTypingUsers(type: "public" | "dm", contextId: string) {
	const now = Date.now();
	const usersList: Array<{ id: number; username: string }> = [];
	for (const [k, entry] of wsTypingMap.entries()) {
		if (entry.expiresAt <= now) {
			wsTypingMap.delete(k);
			continue;
		}
		if (entry.type === type && entry.contextId === contextId) {
			usersList.push({ id: entry.userId, username: entry.username });
		}
	}
	return usersList;
}

function wsBroadcastTypingContext(type: "public" | "dm", contextId: string) {
	const usersList = getActiveTypingUsers(type, contextId);
	const payload = { type: "chat:typing", chatType: type, contextId, users: usersList };
	if (type === "public") {
		wsBroadcastPublic(contextId, payload, true);
	} else {
		const pair = parseDmContextIds(contextId);
		if (pair) wsSendToUsers(pair, payload);
	}
}

function wsClearUserTypingInContext(userId: number | null, type: "public" | "dm", contextId: string) {
	if (!userId) return;
	const key = `${type}:${contextId}:${userId}`;
	if (wsTypingMap.delete(key)) {
		wsBroadcastTypingContext(type, contextId);
	}
}

async function wsNotifyFriendsPresence(userId: number, isOnline: boolean) {
	try {
		const list = await getFriendsList(userId);
		const friendIds = (list || []).map((f: any) => Number(f.friendId)).filter((id: number) => Number.isInteger(id) && id > 0);
		if (friendIds.length) {
			wsSendToUsers(friendIds, {
				type: "chat:presence",
				userId,
				isOnline,
				lastSeen: new Date().toISOString(),
			});
		}
	} catch {}
}

function wsDetachUser(state: WsClientState) {
	const prevUid = state.userId;
	if (!prevUid) return;
	state.userId = null;
	state.username = "";
	const set = wsUserSockets.get(prevUid);
	if (set) {
		set.delete(state);
		if (set.size === 0) {
			wsUserSockets.delete(prevUid);
			const touched = new Set<string>();
			for (const [k, entry] of wsTypingMap.entries()) {
				if (entry.userId === prevUid) {
					wsTypingMap.delete(k);
					touched.add(`${entry.type}|${entry.contextId}`);
				}
			}
			for (const item of touched) {
				const sep = item.indexOf("|");
				wsBroadcastTypingContext(item.slice(0, sep) as "public" | "dm", item.slice(sep + 1));
			}
			wsNotifyFriendsPresence(prevUid, false);
			broadcastPartyPresenceForUser(prevUid);
		}
	}
}

chatWss.on("connection", (ws) => {
	const state: WsClientState = {
		ws,
		userId: null,
		username: "",
		channel: "chat-1",
		dmFriendId: null,
		alive: true,
		typingSentAt: 0,
		authSeq: 0,
	};
	wsClients.add(state);

	ws.on("pong", () => { state.alive = true; });
	ws.on("error", () => {});

	ws.on("message", async (raw) => {
		let msg: any = null;
		try {
			msg = JSON.parse(String(raw || ""));
		} catch {
			return;
		}
		if (!msg || typeof msg !== "object") return;
		const kind = String(msg.type || "");

		if (kind === "ping") {
			wsSend(ws, { type: "pong" });
			return;
		}

		if (kind === "subscribe") {
			if (typeof msg.channel === "string") {
				const ch = msg.channel.trim().toLowerCase();
				if (VALID_PUBLIC_CHANNELS.has(ch)) state.channel = ch;
			}
			if (msg.dmFriendId !== undefined) {
				const fid = Number(msg.dmFriendId);
				state.dmFriendId = Number.isInteger(fid) && fid > 0 ? fid : null;
			}
			wsSend(ws, {
				type: "chat:typing",
				chatType: "public",
				contextId: state.channel,
				users: getActiveTypingUsers("public", state.channel),
			});
			if (state.userId && state.dmFriendId) {
				const ctx = `${Math.min(state.userId, state.dmFriendId)}-${Math.max(state.userId, state.dmFriendId)}`;
				wsSend(ws, {
					type: "chat:typing",
					chatType: "dm",
					contextId: ctx,
					users: getActiveTypingUsers("dm", ctx),
				});
			}
			return;
		}

		if (kind === "auth") {
			const seq = ++state.authSeq;
			if (typeof msg.channel === "string") {
				const ch = msg.channel.trim().toLowerCase();
				if (VALID_PUBLIC_CHANNELS.has(ch)) state.channel = ch;
			}
			const rawFid = Number(msg.dmFriendId);
			state.dmFriendId = Number.isInteger(rawFid) && rawFid > 0 ? rawFid : null;

			const token = typeof msg.token === "string" ? msg.token.trim() : "";
			if (!token) {
				wsDetachUser(state);
				wsSend(ws, { type: "auth:ok", authenticated: false });
				return;
			}

			try {
				const session = await validateSessionToken(token);
				if (state.authSeq !== seq || !wsClients.has(state)) return;
				if (!session || !session.userId) {
					wsDetachUser(state);
					wsSend(ws, { type: "auth:ok", authenticated: false });
					return;
				}
				const moderation = await getUserModerationState(session.userId);
				if (state.authSeq !== seq || !wsClients.has(state)) return;
				if (moderation.banned) {
					wsDetachUser(state);
					wsSend(ws, { type: "auth:ok", authenticated: false, banned: true });
					return;
				}
				if (state.userId && state.userId !== session.userId) {
					wsDetachUser(state);
				}
				const wasAttached = state.userId === session.userId;
				const firstSocketForUser = !wsUserSockets.has(session.userId) || wsUserSockets.get(session.userId)!.size === 0;
				state.userId = session.userId;
				state.username = session.username || "Member";
				if (!wsUserSockets.has(session.userId)) wsUserSockets.set(session.userId, new Set());
				wsUserSockets.get(session.userId)!.add(state);

				wsSend(ws, {
					type: "auth:ok",
					authenticated: true,
					userId: session.userId,
					username: state.username,
				});
				wsSend(ws, {
					type: "chat:typing",
					chatType: "public",
					contextId: state.channel,
					users: getActiveTypingUsers("public", state.channel),
				});

				touchChatPresenceThrottled(session.userId).catch(() => {});
				if (!wasAttached && firstSocketForUser) {
					wsNotifyFriendsPresence(session.userId, true);
					broadcastPartyPresenceForUser(session.userId);
				}
				getUnreadNotifications(session.userId)
					.catch(() => null)
					.then((notifs) => {
						if (!wsClients.has(state) || state.userId !== session.userId) return;
						if (notifs) wsSend(ws, { type: "chat:notifications", success: true, ...notifs });
					});
			} catch {
				if (state.authSeq === seq) {
					wsDetachUser(state);
					wsSend(ws, { type: "auth:ok", authenticated: false });
				}
			}
			return;
		}

		if (kind === "typing") {
			if (!state.userId) return;
			const now = Date.now();
			const isTyping = Boolean(msg.isTyping);
			if (isTyping && now - state.typingSentAt < 180) return;
			state.typingSentAt = now;

			const chatType = msg.chatType === "dm" ? "dm" : msg.chatType === "public" ? "public" : null;
			const contextId = String(msg.contextId || "").trim().slice(0, 80);
			if (!chatType || !contextId) return;

			if (chatType === "public") {
				if (!VALID_PUBLIC_CHANNELS.has(contextId)) return;
			} else {
				const pair = parseDmContextIds(contextId);
				if (!pair || (pair[0] !== state.userId && pair[1] !== state.userId)) return;
			}

			const key = `${chatType}:${contextId}:${state.userId}`;
			if (isTyping) {
				wsTypingMap.set(key, {
					userId: state.userId,
					username: state.username || "Member",
					type: chatType,
					contextId,
					expiresAt: now + 4500,
				});
			} else {
				wsTypingMap.delete(key);
			}
			wsBroadcastTypingContext(chatType, contextId);
		}
	});

	ws.on("close", () => {
		wsClients.delete(state);
		wsDetachUser(state);
	});
});

const wsSweepTimer = setInterval(() => {
	const now = Date.now();
	for (const client of wsClients) {
		if (!client.alive) {
			try { client.ws.terminate(); } catch {}
			wsClients.delete(client);
			wsDetachUser(client);
			continue;
		}
		client.alive = false;
		try {
			if (client.ws.readyState === WebSocket.OPEN) client.ws.ping();
		} catch {}
	}
	const expiredContexts = new Set<string>();
	for (const [k, entry] of wsTypingMap.entries()) {
		if (entry.expiresAt <= now) {
			wsTypingMap.delete(k);
			expiredContexts.add(`${entry.type}|${entry.contextId}`);
		}
	}
	for (const item of expiredContexts) {
		const sep = item.indexOf("|");
		wsBroadcastTypingContext(item.slice(0, sep) as "public" | "dm", item.slice(sep + 1));
	}
}, 25000);
if (wsSweepTimer.unref) wsSweepTimer.unref();

const fastify = Fastify({
	bodyLimit: 6 * 1024 * 1024, // Support high-clarity AI screen share snapshots up to 6MB
	serverFactory: (handler) => {
		const srv = createServer();
		srv.keepAliveTimeout = 65_000;
		srv.headersTimeout = 66_000;
		srv.requestTimeout = 0;
		return srv
			.on("connection", (socket) => {
				socket.setNoDelay(true);
				socket.setKeepAlive(true, 15_000);
			})
			.on("request", (req, res) => {
				res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
				res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
				res.setHeader("X-Content-Type-Options", "nosniff");
				handler(req, res);
			})
			.on("upgrade", (req, socket, head) => {
				socket.on("error", () => {});
				// Match pathname so query parameters from proxies/CDNs do not block valid stream upgrades.
				let upgradePath = "";
				try { upgradePath = new URL(req.url || "/", "http://localhost").pathname; } catch (e) {}
				if (upgradePath === "/app/stream/" || upgradePath === "/app/stream") {
					// Normalize URL so wisp-js ServerConnection always matches even if query parameters were appended or trailing slash stripped.
					req.url = "/app/stream/";
					socket.setKeepAlive(true, 15_000);
					socket.setNoDelay(true);
					responseRelay.routeRequest(req, socket, head, {
						ping_interval: 15,
						TCPSocket: FastTCPSocket,
					});
				} else if (upgradePath === "/api/ws") {
					socket.setKeepAlive(true, 15_000);
					socket.setNoDelay(true);
					chatWss.handleUpgrade(req, socket, head, (ws) => {
						chatWss.emit("connection", ws, req);
					});
				} else {
					socket.end();
				}
			});
	},
});

const BROTLI_FAST_OPTS = {
	params: {
		[zlibConstants.BROTLI_PARAM_QUALITY]: 4,
	},
};
const BROTLI_STATIC_OPTS = {
	params: {
		[zlibConstants.BROTLI_PARAM_QUALITY]: 11,
	},
};

const publicFileCache = new Map();
function sendPublicCachedAsset(fileName, contentType, cacheControl, req, reply) {
	const fullPath = path.join(publicPath, fileName);
	try {
		const st = statSync(fullPath);
		let entry = publicFileCache.get(fullPath);
		if (!entry || entry.mtimeMs !== st.mtimeMs || entry.size !== st.size) {
			const buf = readFileSync(fullPath);
			const gz = buf.length > 1024 ? gzipSync(buf, { level: 9 }) : null;
			const br = buf.length > 1024 ? brotliCompressSync(buf, BROTLI_STATIC_OPTS) : null;
			const etag = `W/"${st.size.toString(16)}-${Math.trunc(st.mtimeMs).toString(16)}"`;
			entry = { mtimeMs: st.mtimeMs, size: st.size, buf, gz, br, etag };
			publicFileCache.set(fullPath, entry);
		}
		reply.header("Cache-Control", cacheControl);
		reply.header("ETag", entry.etag);
		reply.header("Vary", "Accept-Encoding");
		if (req.headers["if-none-match"] === entry.etag) {
			return reply.code(304).send();
		}
		const acceptEncoding = String(req.headers["accept-encoding"] || "");
		if (!req.headers.range) {
			if (entry.br && /\bbr\b/i.test(acceptEncoding)) {
				reply.header("Content-Encoding", "br");
				return reply.type(contentType).send(entry.br);
			}
			if (entry.gz && /\bgzip\b/i.test(acceptEncoding)) {
				reply.header("Content-Encoding", "gzip");
				return reply.type(contentType).send(entry.gz);
			}
		}
		return reply.type(contentType).send(entry.buf);
	} catch {
		return reply.callNotFound();
	}
}

fastify.addHook("onSend", async (req, reply, payload) => {
	if (!reply.getHeader("referrer-policy")) {
		reply.header("Referrer-Policy", "same-origin");
	}
	if (!reply.getHeader("x-content-type-options")) {
		reply.header("X-Content-Type-Options", "nosniff");
	}
	if (!reply.getHeader("strict-transport-security")) {
		reply.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
	}
	if (req.method !== "GET" || reply.statusCode !== 200 || req.headers.range) return payload;
	if (reply.getHeader("content-encoding")) return payload;
	const acceptEncoding = String(req.headers["accept-encoding"] || "");
	const wantsBr = /\bbr\b/i.test(acceptEncoding);
	const wantsGzip = /\bgzip\b/i.test(acceptEncoding);
	if (!wantsBr && !wantsGzip) return payload;
	const ct = String(reply.getHeader("content-type") || "");
	if (!/(?:text\/|javascript|json|svg|webmanifest|xml)/i.test(ct)) return payload;
	if (typeof payload !== "string" && !Buffer.isBuffer(payload)) return payload;
	const raw = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
	if (raw.length < 1024) return payload;
	reply.header("Vary", "Accept-Encoding");
	reply.removeHeader("content-length");
	if (wantsBr) {
		reply.header("Content-Encoding", "br");
		return brotliCompressSync(raw, BROTLI_FAST_OPTS);
	}
	reply.header("Content-Encoding", "gzip");
	return gzipSync(raw, { level: 6 });
});

fastify.get("/", async (req, reply) => sendPublicCachedAsset("index.html", "text/html; charset=utf-8", "no-cache, must-revalidate", req, reply));
fastify.get("/index.html", async (req, reply) => {
	const rawUrl = String(req.url || "");
	const qIdx = rawUrl.indexOf("?");
	const qs = qIdx >= 0 ? rawUrl.slice(qIdx) : "";
	return reply.redirect("/" + qs, 301);
});
fastify.get("/app/runtime.js", async (req, reply) => sendPublicCachedAsset("app/runtime.js", "application/javascript; charset=utf-8", "no-cache, must-revalidate", req, reply));
fastify.get("/app/boot.js", async (req, reply) => sendPublicCachedAsset("app/boot.js", "application/javascript; charset=utf-8", "public, max-age=604800, s-maxage=2592000, stale-while-revalidate=86400", req, reply));
fastify.get("/app/worker.js", async (req, reply) => {
	reply.header("Service-Worker-Allowed", "/");
	return sendPublicCachedAsset("app/worker.js", "application/javascript; charset=utf-8", "public, max-age=300, s-maxage=3600", req, reply);
});
fastify.get("/privacy-cloak.js", async (req, reply) => sendPublicCachedAsset("privacy-cloak.js", "application/javascript; charset=utf-8", "public, max-age=604800, s-maxage=2592000, stale-while-revalidate=86400", req, reply));
fastify.get("/manifest.webmanifest", async (req, reply) => sendPublicCachedAsset("manifest.webmanifest", "application/manifest+json; charset=utf-8", "public, max-age=604800, s-maxage=2592000", req, reply));
fastify.get("/assets/main.css", async (req, reply) => sendPublicCachedAsset("assets/main.css", "text/css; charset=utf-8", "public, max-age=604800, s-maxage=2592000", req, reply));
fastify.get("/app/config.js", async (req, reply) => sendPublicCachedAsset("app/config.js", "application/javascript; charset=utf-8", "public, max-age=604800, s-maxage=2592000", req, reply));
fastify.get("/app/query.js", async (req, reply) => sendPublicCachedAsset("app/query.js", "application/javascript; charset=utf-8", "public, max-age=604800, s-maxage=2592000", req, reply));
fastify.get("/app/single-loader.js", async (req, reply) => {
	reply.header("Access-Control-Allow-Origin", "*");
	reply.header("Cross-Origin-Resource-Policy", "cross-origin");
	return sendPublicCachedAsset("app/single-loader.js", "application/javascript; charset=utf-8", "public, max-age=300, s-maxage=3600, stale-while-revalidate=86400", req, reply);
});
fastify.get("/tsw-v2.html", async (req, reply) => {
	reply.header("Access-Control-Allow-Origin", "*");
	return sendPublicCachedAsset("tsw-v2.html", "text/html; charset=utf-8", "public, max-age=120, s-maxage=1800, stale-while-revalidate=86400", req, reply);
});
fastify.get("/download/tsw-v2.html", async (req, reply) => {
	reply.header("Content-Disposition", 'attachment; filename="tsw-v2.html"');
	return sendPublicCachedAsset("tsw-v2.html", "text/html; charset=utf-8", "public, max-age=120, s-maxage=1800", req, reply);
});

fastify.register(fastifyStatic, {
	root: publicPath,
	index: false,
	decorateReply: true,
	cacheControl: false,
	etag: true,
	setHeaders: (res, filePath) => {
		if (/\/app\/worker\.js$/i.test(filePath)) {
			res.setHeader("Service-Worker-Allowed", "/");
			res.setHeader("Cache-Control", "public, max-age=300, s-maxage=3600");
			return;
		}
		if (filePath.endsWith(".html")) {
			res.setHeader("Cache-Control", "public, max-age=120, s-maxage=1800, stale-while-revalidate=86400");
		} else if (/\.(?:png|jpe?g|webp|ico|svg|woff2?|css|js)$/i.test(filePath)) {
			res.setHeader("Cache-Control", "public, max-age=604800, s-maxage=2592000, stale-while-revalidate=86400");
		} else {
			res.setHeader("Cache-Control", "public, max-age=3600, s-maxage=86400");
		}
	},
});

fastify.get("/workspace.html", async (req, reply) => {
	const rawUrl = String(req.url || "");
	const qIdx = rawUrl.indexOf("?");
	const qs = qIdx >= 0 ? rawUrl.slice(qIdx) : "";
	return reply.redirect("/" + qs, 302);
});

const moduleJsCache = new Map();
const moduleBinCache = new Map();
const moduleGzipCache = new Map();
const moduleBrotliCache = new Map();
const moduleEtagCache = new Map();
function readCleanModuleJs(dirPath, fileName) {
	const fullPath = path.join(dirPath, fileName);
	if (!moduleJsCache.has(fullPath)) {
		const raw = readFileSync(fullPath, "utf8");
		const cleaned = raw.replace(/\r?\n?\/\/# sourceMappingURL=[^\r\n]*/g, "");
		moduleJsCache.set(fullPath, cleaned);
	}
	return moduleJsCache.get(fullPath);
}
function readCachedBinary(dirPath, fileName) {
	const fullPath = path.join(dirPath, fileName);
	if (!moduleBinCache.has(fullPath)) {
		moduleBinCache.set(fullPath, readFileSync(fullPath));
	}
	return moduleBinCache.get(fullPath);
}

function warmProxyAssetEntry(rootPath: string, relativePath: string) {
	try {
		const root = path.resolve(rootPath);
		const fullPath = path.resolve(root, relativePath);
		if (!fullPath.startsWith(root + path.sep)) return;
		const st = statSync(fullPath);
		if (!st.isFile()) return;
		let buf = moduleBinCache.get(fullPath);
		if (!buf) {
			buf = readFileSync(fullPath);
			moduleBinCache.set(fullPath, buf);
		}
		if (!moduleEtagCache.has(fullPath)) {
			moduleEtagCache.set(fullPath, `W/"${st.size.toString(16)}-${Math.trunc(st.mtimeMs).toString(16)}"`);
		}
		const ext = path.extname(fullPath).toLowerCase();
		const compressible = ext === ".js" || ext === ".mjs" || ext === ".wasm" || ext === ".json" || ext === ".css";
		if (compressible && buf.length > 1024) {
			if (!moduleBrotliCache.has(fullPath)) {
				moduleBrotliCache.set(fullPath, brotliCompressSync(buf, BROTLI_FAST_OPTS));
			}
			if (!moduleGzipCache.has(fullPath)) {
				moduleGzipCache.set(fullPath, gzipSync(buf, { level: 6 }));
			}
		}
	} catch {}
}

// Serve the core browser bundles and transport with Brotli/Gzip + ETag caching.
function sendProxyPackageAsset(rootPath, relativePath, req, reply, fallbackToNotFound = false) {
	const root = path.resolve(rootPath);
	const cleanRel = String(relativePath || "");
	const fullPath = path.resolve(root, cleanRel);
	if (!fullPath.startsWith(root + path.sep)) {
		if (fallbackToNotFound && !/\.(js|mjs|wasm|json|css|map)$/i.test(cleanRel)) {
			return reply.callNotFound();
		}
		return reply.code(400).type("text/plain; charset=utf-8").send("Invalid asset path.");
	}
	try {
		const ext = path.extname(fullPath).toLowerCase();
		const types = {
			".js": "application/javascript; charset=utf-8",
			".mjs": "application/javascript; charset=utf-8",
			".wasm": "application/wasm",
			".json": "application/json; charset=utf-8",
			".css": "text/css; charset=utf-8",
			".map": "application/json; charset=utf-8",
		};
		let buf = moduleBinCache.get(fullPath);
		let etag = moduleEtagCache.get(fullPath);
		if (!buf || !etag) {
			const st = statSync(fullPath);
			if (!st.isFile()) {
				throw new Error("Not a file");
			}
			buf = readFileSync(fullPath);
			etag = `W/"${st.size.toString(16)}-${Math.trunc(st.mtimeMs).toString(16)}"`;
			moduleBinCache.set(fullPath, buf);
			moduleEtagCache.set(fullPath, etag);
		}
		reply.header("Cache-Control", "public, max-age=604800, s-maxage=604800, immutable");
		reply.header("ETag", etag);
		reply.header("Vary", "Accept-Encoding");
		if (req.headers["if-none-match"] === etag) {
			return reply.code(304).send();
		}
		const acceptEncoding = String(req.headers["accept-encoding"] || "");
		const compressible = ext === ".js" || ext === ".mjs" || ext === ".wasm" || ext === ".json" || ext === ".css";
		if (compressible && !req.headers.range && buf.length > 1024) {
			if (/\bbr\b/i.test(acceptEncoding)) {
				let br = moduleBrotliCache.get(fullPath);
				if (!br) {
					br = brotliCompressSync(buf, BROTLI_FAST_OPTS);
					moduleBrotliCache.set(fullPath, br);
				}
				reply.header("Content-Encoding", "br");
				return reply.type(types[ext] || "application/octet-stream").send(br);
			}
			if (/\bgzip\b/i.test(acceptEncoding)) {
				let gz = moduleGzipCache.get(fullPath);
				if (!gz) {
					gz = gzipSync(buf, { level: 6 });
					moduleGzipCache.set(fullPath, gz);
				}
				reply.header("Content-Encoding", "gzip");
				return reply.type(types[ext] || "application/octet-stream").send(gz);
			}
		}
		return reply.type(types[ext] || "application/octet-stream").send(buf);
	} catch {
		if (fallbackToNotFound && !/\.(js|mjs|wasm|json|css|map)$/i.test(cleanRel)) {
			return reply.callNotFound();
		}
		return reply.code(404).type("text/plain; charset=utf-8").send("Asset not found.");
	}
}
fastify.get("/lib/core/*", async (req, reply) => sendProxyPackageAsset(responseEnginePath, req.params["*"], req, reply, true));
fastify.get("/files/ctrl/*", async (req, reply) => sendProxyPackageAsset(responseControllerPath, req.params["*"], req, reply));
fastify.get("/files/utils/*", async (req, reply) => sendProxyPackageAsset(responseUtilsPath, req.params["*"], req, reply));
fastify.get("/files/net/*", async (req, reply) => sendProxyPackageAsset(responseTransportPath, req.params["*"], req, reply));
fastify.get("/files/wasm/*", async (req, reply) => sendProxyPackageAsset(responseLibcurlJsPath, req.params["*"], req, reply));

fastify.get("/api/info", async (req, reply) => {
	reply.header("Cache-Control", "public, max-age=30, s-maxage=60");
	return {
		time: Date.now(),
		uptime: Math.round(process.uptime()),
	};
});

function isBlockedBareHost(hostname: string): boolean {
	let h = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
	if (!h) return true;
	// Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) so all IPv4 private rules apply uniformly
	if (h.startsWith("::ffff:")) {
		const mapped = h.slice(7);
		if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(mapped)) {
			h = mapped;
		} else {
			return true;
		}
	}
	if (
		h === "localhost" ||
		h === "0.0.0.0" ||
		h === "::1" ||
		h === "::" ||
		h.endsWith(".localhost") ||
		h.endsWith(".local") ||
		h.endsWith(".internal") ||
		h === "metadata.google.internal" ||
		h === "metadata"
	) {
		return true;
	}
	const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
	if (ipv4) {
		const a = Number(ipv4[1]);
		const b = Number(ipv4[2]);
		if (a === 10 || a === 127 || a === 0) return true;
		if (a === 169 && b === 254) return true;
		if (a === 192 && b === 168) return true;
		if (a === 172 && b >= 16 && b <= 31) return true;
		if (a === 100 && b >= 64 && b <= 127) return true;
		if (a >= 224) return true;
	}
	if (h.includes(":")) {
		if (h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:") || h.startsWith("ff")) {
			return true;
		}
	}
	return false;
}

fastify.register(async function bareRelayPlugin(scope) {
	scope.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => {
		done(null, body);
	});

	scope.get("/api/bare", async (_req, reply) => {
		reply.header("Cache-Control", "no-store");
		return { ok: true, mode: "bare", time: Date.now() };
	});

	scope.post("/api/bare", async (req, reply) => {
		const rawUrl = String(req.headers["x-bare-url"] || "").trim();
		const rawMethod = String(req.headers["x-bare-method"] || "GET").trim().toUpperCase();
		const allowedMethods = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
		const method = allowedMethods.has(rawMethod) ? rawMethod : "GET";

		let target: URL;
		try {
			target = new URL(rawUrl);
		} catch {
			return reply.code(400).send({ error: "Invalid target URL." });
		}
		if (target.protocol !== "http:" && target.protocol !== "https:") {
			return reply.code(400).send({ error: "Unsupported protocol." });
		}
		if (isBlockedBareHost(target.hostname)) {
			return reply.code(403).send({ error: "Target host is not permitted." });
		}
		// Resolve DNS before fetching to prevent DNS-rebinding or private-IP SSRF
		if (!net.isIP(target.hostname.replace(/^\[|\]$/g, ""))) {
			try {
				const resolved = await dnsPromises.lookup(target.hostname, { all: true });
				if (resolved.some((r) => isBlockedBareHost(r.address))) {
					return reply.code(403).send({ error: "Target host resolved to a restricted network address." });
				}
			} catch {
				// Let upstream fetch report DNS resolution error cleanly
			}
		}

		const forwardHeaders = new Headers();
		const blockedReqHeaders = new Set([
			"host", "connection", "content-length", "transfer-encoding",
			"keep-alive", "upgrade", "proxy-connection", "te", "trailer", "accept-encoding"
		]);
		const rawHeadersJson = req.headers["x-bare-headers"];
		if (typeof rawHeadersJson === "string" && rawHeadersJson.length < 32768) {
			try {
				const parsed = JSON.parse(rawHeadersJson);
				if (Array.isArray(parsed)) {
					for (const pair of parsed) {
						if (Array.isArray(pair) && pair.length >= 2) {
							const k = String(pair[0] || "").trim();
							if (k && !blockedReqHeaders.has(k.toLowerCase())) {
								forwardHeaders.append(k, String(pair[1] ?? ""));
							}
						}
					}
				} else if (parsed && typeof parsed === "object") {
					for (const [k, v] of Object.entries(parsed)) {
						if (k && !blockedReqHeaders.has(k.toLowerCase()) && v != null) {
							forwardHeaders.set(k, String(v));
						}
					}
				}
			} catch {}
		}

		const ctl = new AbortController();
		const timer = setTimeout(() => ctl.abort(), 25000);
		try {
			const init: RequestInit = {
				method,
				headers: forwardHeaders,
				redirect: "manual",
				signal: ctl.signal,
			};
			if (method !== "GET" && method !== "HEAD" && req.body) {
				init.body = req.body as unknown as BodyInit;
			}

			const upstream = await fetch(target.href, init);
			const outHeaders: [string, string][] = [];
			const skipResHeaders = new Set([
				"content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"
			]);
			const getSetCookie = (upstream.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
			const setCookies = typeof getSetCookie === "function" ? getSetCookie.call(upstream.headers) : [];
			upstream.headers.forEach((val, key) => {
				const lk = key.toLowerCase();
				if (skipResHeaders.has(lk) || (lk === "set-cookie" && setCookies.length > 0)) return;
				outHeaders.push([key, val]);
			});
			for (const cookie of setCookies) {
				outHeaders.push(["set-cookie", cookie]);
			}

			const meta = {
				status: upstream.status,
				statusText: upstream.statusText || "",
				headers: outHeaders,
			};
			const bodyBuf = method === "HEAD" ? Buffer.alloc(0) : Buffer.from(await upstream.arrayBuffer());
			reply.header("Cache-Control", "no-store");
			reply.header("X-Bare-Response", Buffer.from(JSON.stringify(meta), "utf8").toString("base64"));
			return reply.code(200).type("application/octet-stream").send(bodyBuf);
		} catch (err: unknown) {
			const msg = err instanceof Error ? err.message : String(err || "Upstream fetch failed");
			return reply.code(502).send({ error: msg });
		} finally {
			clearTimeout(timer);
		}
	});
});

const geoCache = new Map();
const GEO_CACHE_TTL_MS = 30 * 60 * 1000;

fastify.get("/api/geo", async (req, reply) => {
	const cfIp = typeof req.headers["cf-connecting-ip"] === "string" ? req.headers["cf-connecting-ip"].trim() : "";
	const realIp = typeof req.headers["x-real-ip"] === "string" ? req.headers["x-real-ip"].trim() : "";
	const forwarded = typeof req.headers["x-forwarded-for"] === "string" ? req.headers["x-forwarded-for"].split(",")[0].trim() : "";
	const rawIp = cfIp || realIp || forwarded || req.ip || "";
	// Clean IPv6-mapped IPv4 e.g. ::ffff:1.2.3.4
	const clientIp = rawIp ? rawIp.replace(/^::ffff:/, "") : "";
	const isLocal = !clientIp || clientIp === "::1" || clientIp.startsWith("127.") || clientIp.startsWith("10.") || clientIp.startsWith("192.168.") || /^172\.(1[6-9]|2\d|3[01])\./.test(clientIp);
	const cacheKey = isLocal ? "__local__" : clientIp;

	const now = Date.now();
	const cachedGeo = geoCache.get(cacheKey);
	if (cachedGeo && cachedGeo.expiresAt > now) {
		reply.header("Cache-Control", "private, max-age=600");
		return cachedGeo.payload;
	}

	reply.header("Cache-Control", "private, max-age=300");

	const saveGeo = (payload: any) => {
		if (geoCache.size > 500) geoCache.clear();
		geoCache.set(cacheKey, { payload, expiresAt: now + GEO_CACHE_TTL_MS });
		return payload;
	};

	// 1. Try ipwho.is with client IP if public, otherwise default query
	const queryUrl = !isLocal
		? `https://ipwho.is/${encodeURIComponent(clientIp)}`
		: "https://ipwho.is/";

	try {
		const res = await fetch(queryUrl, { signal: AbortSignal.timeout(3500) });
		const data = await res.json();
		if (data && data.success !== false && typeof data.latitude === "number" && typeof data.longitude === "number") {
			return saveGeo({
				success: true,
				ip: data.ip || clientIp,
				city: data.city || "",
				region: data.region || "",
				country: data.country || "",
				latitude: data.latitude,
				longitude: data.longitude,
				timezone: data.timezone?.id || Intl.DateTimeFormat().resolvedOptions().timeZone || "America/New_York",
			});
		}
	} catch (e) {}

	// 2. Fallback to ipapi.co
	try {
		const ipapiUrl = !isLocal
			? `https://ipapi.co/${encodeURIComponent(clientIp)}/json/`
			: "https://ipapi.co/json/";
		const res2 = await fetch(ipapiUrl, { signal: AbortSignal.timeout(3500) });
		const data2 = await res2.json();
		if (data2 && !data2.error && typeof data2.latitude === "number" && typeof data2.longitude === "number") {
			return saveGeo({
				success: true,
				ip: data2.ip || clientIp,
				city: data2.city || "",
				region: data2.region || "",
				country: data2.country_name || "",
				latitude: data2.latitude,
				longitude: data2.longitude,
				timezone: data2.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || "America/New_York",
			});
		}
	} catch (e2) {}

	// 3. Fallback to geojs.io
	try {
		const geojsUrl = !isLocal
			? `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(clientIp)}.json`
			: "https://get.geojs.io/v1/ip/geo.json";
		const res3 = await fetch(geojsUrl, { signal: AbortSignal.timeout(3500) });
		const data3 = await res3.json();
		const lat3 = Number(data3?.latitude);
		const lon3 = Number(data3?.longitude);
		if (data3 && Number.isFinite(lat3) && Number.isFinite(lon3)) {
			return saveGeo({
				success: true,
				ip: data3.ip || clientIp,
				city: data3.city || "",
				region: data3.region || "",
				country: data3.country || "",
				latitude: lat3,
				longitude: lon3,
				timezone: data3.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || "America/New_York",
			});
		}
	} catch (e3) {}

	return {
		success: false,
		latitude: 40.7128,
		longitude: -74.0060,
		timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "America/New_York",
		city: "",
	};
});

function getSessionContext(req) {
	const forwarded = req.headers["x-forwarded-for"];
	const ip = forwarded ? String(forwarded).split(",")[0].trim() : req.ip;
	const userAgent = (req.headers["user-agent"] || "").toString();
	return { userAgent, ip };
}

function extractBearerToken(req) {
	const authHeader = req.headers.authorization;
	if (!authHeader || typeof authHeader !== "string") return "";
	return authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : authHeader.trim();
}

async function resolveOptionalAuthUserId(req, reply) {
	const token = extractBearerToken(req);
	if (!token) return null;
	const session = await validateSessionToken(token);
	if (session && session.userId) return session.userId;

	const verified = await verifyAuth(req.headers.authorization).catch(() => null);
	if (verified && verified.dbUserId) return verified.dbUserId;

	reply.code(401);
	throw new Error("Session expired or invalid. Please sign in again.");
}

function buildDefaultGuestProfile() {
	return {
		id: 0,
		userId: 0,
		name: "Voyager",
		avatar: "astronaut",
		themeColor: "#5aa2ff",
		bio: "Curator of the cosmos",
		shortcuts: JSON.stringify([
			{ name: "TikTok", url: "https://www.tiktok.com" },
			{ name: "Instagram", url: "https://www.instagram.com" },
			{ name: "GeForce NOW", url: "https://play.geforcenow.com" },
			{ name: "Cork7", url: "https://cork7.com" }
		]),
		preferences: JSON.stringify({
			searchEngine: "https://www.google.com/search?q=",
			stars: true,
			shoot: true,
			bg: "stars",
			season: "snow"
		}),
		isDefault: true
	};
}

function authErrorStatus(err, reply, fallback = 400) {
	if (reply?.statusCode >= 400) return reply.statusCode;
	const msg = String(err?.message || "");
	if (/Authentication|Session expired/i.test(msg)) return 401;
	if (/banned|Access denied|Only the Owner|Owner access/i.test(msg)) return 403;
	return fallback;
}

const routeRateBuckets = new Map();
function checkRouteRateLimit(key, maxHits, windowMs) {
	const now = Date.now();
	if (routeRateBuckets.size > 4000) {
		for (const [k, v] of routeRateBuckets.entries()) {
			if (v.resetAt <= now) routeRateBuckets.delete(k);
		}
	}
	let bucket = routeRateBuckets.get(key);
	if (!bucket || bucket.resetAt <= now) {
		bucket = { count: 1, resetAt: now + windowMs };
		routeRateBuckets.set(key, bucket);
		return { ok: true, retryAfterSec: 0 };
	}
	bucket.count += 1;
	if (bucket.count > maxHits) {
		return { ok: false, retryAfterSec: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)) };
	}
	return { ok: true, retryAfterSec: 0 };
}

function getClientIpKey(req) {
	const forwarded = req.headers["x-forwarded-for"];
	const raw = forwarded ? String(forwarded).split(",")[0].trim() : req.ip;
	return String(raw || "unknown").replace(/^::ffff:/, "");
}

// Authentication API (Sign Up, Login, Logout, Me)
fastify.post("/api/auth/signup", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const rl = checkRouteRateLimit(`signup:${getClientIpKey(req)}`, 10, 60_000);
		if (!rl.ok) {
			reply.header("Retry-After", String(rl.retryAfterSec));
			reply.code(429);
			return { success: false, error: "Too many sign-up attempts. Please wait a minute and try again." };
		}
		const body = req.body || {};
		const username = typeof body.username === "string" ? body.username.trim() : "";
		const password = typeof body.password === "string" ? body.password : "";

		if (!username || !password) {
			reply.code(400);
			return { success: false, error: "Username and password are required" };
		}

		const result = await signUpUser(username, password, undefined, getSessionContext(req));
		const isOwner = isUserAdmin(result.user);
		return {
			success: true,
			...result,
			user: {
				...result.user,
				role: result.user.role || (isOwner ? 'owner' : 'TSW User'),
				isOwner,
				isAdmin: isOwner
			}
		};
	} catch (err) {
		req.log.error(err);
		if (isDatabaseQueryError(err)) {
			reply.code(503);
			return { success: false, error: "Database is waking up. Please try again in a moment." };
		}
		reply.code(400);
		return { success: false, error: err.message || "Failed to create account" };
	}
});

fastify.post("/api/auth/login", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const rl = checkRouteRateLimit(`login:${getClientIpKey(req)}`, 15, 60_000);
		if (!rl.ok) {
			reply.header("Retry-After", String(rl.retryAfterSec));
			reply.code(429);
			return { success: false, error: "Too many sign-in attempts. Please wait a minute and try again." };
		}
		const body = req.body || {};
		const username = typeof body.username === "string" ? body.username.trim() : "";
		const password = typeof body.password === "string" ? body.password : "";

		if (!username || !password) {
			reply.code(400);
			return { success: false, error: "Username and password are required" };
		}

		const result = await loginUser(username, password, getSessionContext(req));
		const moderation = await getUserModerationState(result.user.id);
		if (moderation.banned) {
			reply.code(403);
			return { success: false, error: "This account has been banned from TSW." };
		}
		const isOwner = isUserAdmin(result.user);
		return {
			success: true,
			...result,
			user: {
				...result.user,
				role: result.user.role || (isOwner ? 'owner' : 'TSW User'),
				isOwner,
				isAdmin: isOwner
			}
		};
	} catch (err) {
		req.log.error(err);
		if (isDatabaseQueryError(err)) {
			reply.code(503);
			return { success: false, error: "Database is waking up. Please try signing in again in a moment." };
		}
		reply.code(401);
		return { success: false, error: err.message || "Invalid credentials" };
	}
});

fastify.post("/api/auth/logout", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		if (token) {
			await revokeCurrentSession(token);
		}
		return { success: true };
	} catch (err) {
		return { success: true };
	}
});

fastify.get("/api/auth/me", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		if (token) {
			const session = await validateSessionToken(token);
			if (session) {
				const user = await getUserById(session.userId);
				if (user) {
					const profiles = await getUserProfiles(user.id);
					const activeProfile = profiles.find(p => p.isDefault) || profiles[0];
					const isOwner = isUserAdmin(user);
					const badgeInfo = await computeUserBadges(user.id, user, activeProfile);
					return {
						success: true,
						authenticated: true,
						user: {
							id: user.id,
							username: user.username,
							email: user.email,
							hasRealEmail: isRealEmailAddress(user.email),
							role: user.role || (isOwner ? 'owner' : 'TSW User'),
							roles: parseRoles(user.role || (isOwner ? 'owner' : 'TSW User')),
							isOwner,
							isAdmin: isOwner,
							badges: badgeInfo.badges,
							stats: badgeInfo.stats,
							createdAt: user.createdAt,
						},
						profiles,
						activeProfile
					};
				}
			}
		}
		return { success: true, authenticated: false };
	} catch (err) {
		req.log.error(err);
		reply.code(503);
		return { success: false, authenticated: false, retryable: true, error: "Temporary authentication service error" };
	}
});

// Cloud SQL Profiles API
fastify.get("/api/profiles", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await resolveOptionalAuthUserId(req, reply);
		if (!userId) {
			return { success: true, guest: true, profiles: [buildDefaultGuestProfile()] };
		}
		let list = await getUserProfiles(userId);
		if (list.length === 0) {
			const initial = await createProfile(userId, {
				name: "Voyager",
				avatar: "astronaut",
				themeColor: "#5aa2ff",
				bio: "Curator of the cosmos",
				shortcuts: JSON.stringify([
					{ name: "TikTok", url: "https://www.tiktok.com" },
					{ name: "Instagram", url: "https://www.instagram.com" },
					{ name: "GeForce NOW", url: "https://play.geforcenow.com" },
					{ name: "Cork7", url: "https://cork7.com" }
				]),
				preferences: JSON.stringify({
					searchEngine: "https://www.google.com/search?q=",
					stars: true,
					shoot: true,
					bg: "stars",
					season: "snow"
				}),
				isDefault: true
			});
			list = [initial];
		}
		return { success: true, profiles: list };
	} catch (err) {
		req.log.error(err);
		const code = authErrorStatus(err, reply, 500);
		reply.code(code);
		return { success: false, error: code === 401 ? (err.message || "Session expired or invalid.") : "Database operation failed" };
	}
});

fastify.post("/api/profiles", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const body = req.body || {};
		if (!body.name || !body.name.trim()) {
			reply.code(400);
			return { success: false, error: "Profile name is required" };
		}
		const profile = await createProfile(userId, {
			name: body.name.trim(),
			avatar: body.avatar || "astronaut",
			themeColor: body.themeColor || "#5aa2ff",
			bio: body.bio || "",
			shortcuts: body.shortcuts,
			preferences: body.preferences,
			isDefault: !!body.isDefault
		});
		return { success: true, profile };
	} catch (err) {
		req.log.error(err);
		const code = authErrorStatus(err, reply, 500);
		reply.code(code);
		return { success: false, error: code < 500 ? err.message : "Failed to create profile" };
	}
});

fastify.put("/api/profiles/:id", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const profileId = parseInt(req.params.id, 10);
		if (isNaN(profileId)) {
			reply.code(400);
			return { success: false, error: "Invalid profile ID" };
		}
		const body = req.body || {};
		const updated = await updateProfile(profileId, userId, body);
		if (!updated) {
			reply.code(404);
			return { success: false, error: "Profile not found" };
		}
		return { success: true, profile: updated };
	} catch (err) {
		req.log.error(err);
		const code = authErrorStatus(err, reply, 500);
		reply.code(code);
		return { success: false, error: code < 500 ? err.message : "Failed to update profile" };
	}
});

fastify.delete("/api/profiles/:id", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const profileId = parseInt(req.params.id, 10);
		if (isNaN(profileId)) {
			reply.code(400);
			return { success: false, error: "Invalid profile ID" };
		}
		const deleted = await deleteProfile(profileId, userId);
		if (!deleted) {
			reply.code(404);
			return { success: false, error: "Profile not found" };
		}
		return { success: true, deletedId: profileId };
	} catch (err) {
		req.log.error(err);
		const code = authErrorStatus(err, reply, 500);
		reply.code(code);
		return { success: false, error: code < 500 ? err.message : "Failed to delete profile" };
	}
});

// Helper for authenticated user in chat, security, and friends
async function getAuthSession(req, reply) {
	const token = extractBearerToken(req);
	if (!token) {
		reply.code(401);
		throw new Error("Authentication required. Please sign in.");
	}
	const session = await validateSessionToken(token);
	if (!session || !session.userId) {
		reply.code(401);
		throw new Error("Session expired or invalid. Please sign in again.");
	}
	const moderation = await getUserModerationState(session.userId);
	if (moderation.banned) {
		reply.code(403);
		throw new Error("This account has been banned from TSW.");
	}
	return session;
}

async function getAuthUserId(req, reply) {
	const session = await getAuthSession(req, reply);
	return session.userId;
}

// TSW AI API. Server-side multi-provider & multi-version router (free-tier Gemini + optional free-tier provider keys).
const aiDailyUsage = new Map();

function getGeminiClient() {
  const apiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "";
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

const AI_CATALOG = [
  {
    id: "gemini",
    label: "Gemini",
    engine: "gemini",
    builtIn: true,
    envKeyName: "GEMINI_API_KEY",
    noticeName: "Google Gemini",
    isAvailable: () => Boolean(process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY),
    versions: [
      { id: "gemini-3.5-flash-lite", label: "3.5 Flash Lite", badge: "Fast", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.LOW, isDefault: true },
      { id: "gemini-4-hydrogen", label: "4 Hydrogen", badge: "Balanced", modelName: "gemini-4-hydrogen", thinkingLevel: ThinkingLevel.MEDIUM },
      { id: "gemini-4-hydrogen:high", label: "4 Hydrogen · Deep", badge: "Reasoning", modelName: "gemini-4-hydrogen", thinkingLevel: ThinkingLevel.HIGH },
    ],
  },
  {
    id: "coder",
    label: "Code & STEM",
    engine: "gemini",
    builtIn: true,
    envKeyName: "GEMINI_API_KEY",
    noticeName: "Google Gemini",
    systemPrompt: "You are TSW Code & STEM AI, a senior software engineer and STEM specialist built into TSW v2. Deliver clean, bug-free, copy-paste-ready code, pinpoint root causes when debugging errors or screenshots of code, and show clear step-by-step math or science reasoning without fluff.",
    isAvailable: () => Boolean(process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY),
    versions: [
      { id: "coder-deep", label: "Deep Debug", badge: "Reasoning", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.HIGH, isDefault: true },
      { id: "coder-fast", label: "Fast Code", badge: "Instant", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.LOW },
      { id: "coder-math", label: "Math & Proofs", badge: "Step-by-Step", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.HIGH, systemPromptExtra: "Focus on rigorous step-by-step mathematical and scientific derivations, clearly showing each transformation and final boxed answer." },
    ],
  },
  {
    id: "tutor",
    label: "Study Tutor",
    engine: "gemini",
    builtIn: true,
    envKeyName: "GEMINI_API_KEY",
    noticeName: "Google Gemini",
    systemPrompt: "You are TSW Study Tutor, a patient, encouraging tutor built into TSW v2. Break down homework, readings, and concepts into clear, easy-to-follow steps, highlight key definitions, and explain the 'why' behind answers so the student actually understands.",
    isAvailable: () => Boolean(process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY),
    versions: [
      { id: "tutor-step", label: "Step-by-Step", badge: "Homework", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.MEDIUM, isDefault: true },
      { id: "tutor-summary", label: "Quick Notes", badge: "Concise", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.LOW, systemPromptExtra: "Keep explanations tight and scannable with bullet-point takeaways and key terms." },
      { id: "tutor-quiz", label: "Quiz & Practice", badge: "Practice", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.MEDIUM, systemPromptExtra: "Turn topics or notes into helpful practice questions, flashcards, and self-checks with clear answer explanations." },
    ],
  },
  {
    id: "web",
    label: "Web Reader",
    engine: "gemini",
    builtIn: true,
    envKeyName: "GEMINI_API_KEY",
    noticeName: "Google Gemini",
    systemPrompt: "You are TSW Web Reader, a research and link-reading assistant built into TSW v2. When the user includes any webpage URL, read the linked page carefully and summarize, extract facts, or answer questions grounded directly in its content. Keep responses crisp, structured, and factual.",
    isAvailable: () => Boolean(process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY),
    versions: [
      { id: "web-reader", label: "Link Reader", badge: "Reads URLs", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.LOW, useUrlContext: true, isDefault: true },
      { id: "web-research", label: "Deep Brief", badge: "Detailed", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.HIGH, useUrlContext: true },
    ],
  },
  {
    id: "creative",
    label: "Creative",
    engine: "gemini",
    builtIn: true,
    envKeyName: "GEMINI_API_KEY",
    noticeName: "Google Gemini",
    systemPrompt: "You are TSW Creative Studio, an imaginative writer, brainstormer, and editor built into TSW v2. Craft vivid stories, catchy titles, essays, scripts, and sharp rewrites with natural voice and zero generic filler.",
    isAvailable: () => Boolean(process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY),
    versions: [
      { id: "creative-write", label: "Writer", badge: "Stories", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.MEDIUM, isDefault: true },
      { id: "creative-ideas", label: "Brainstorm", badge: "Fast Ideas", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.LOW, systemPromptExtra: "Generate varied, original, concrete options instead of generic clichés." },
      { id: "creative-edit", label: "Polish & Edit", badge: "Rewriter", modelName: "gemini-3.5-flash-lite", thinkingLevel: ThinkingLevel.MEDIUM, systemPromptExtra: "Improve clarity, flow, grammar, and tone while preserving the user's authentic voice." },
    ],
  },
  {
    id: "groq",
    label: "Groq · Llama",
    external: true,
    envKeyName: "GROQ_API_KEY",
    noticeName: "Groq Cloud",
    isAvailable: () => Boolean(process.env.GROQ_API_KEY),
    versions: [
      { id: "llama-3.3-70b-versatile", label: "Llama 3.3 70B", badge: "General", modelName: "llama-3.3-70b-versatile", isDefault: true },
      { id: "llama-3.1-8b-instant", label: "Llama 3.1 8B", badge: "Instant", modelName: "llama-3.1-8b-instant" },
      { id: "qwen-qwq-32b", label: "Qwen QwQ 32B", badge: "Reasoning", modelName: "qwen-qwq-32b" },
    ],
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    external: true,
    envKeyName: "OPENROUTER_API_KEY",
    noticeName: "OpenRouter Free Models",
    isAvailable: () => Boolean(process.env.OPENROUTER_API_KEY),
    versions: [
      { id: "deepseek/deepseek-chat-v3-0324:free", label: "DeepSeek V3", badge: "Free", modelName: "deepseek/deepseek-chat-v3-0324:free", isDefault: true },
      { id: "deepseek/deepseek-r1:free", label: "DeepSeek R1", badge: "Free · Reason", modelName: "deepseek/deepseek-r1:free" },
      { id: "meta-llama/llama-3.3-70b-instruct:free", label: "Llama 3.3 70B", badge: "Free", modelName: "meta-llama/llama-3.3-70b-instruct:free" },
      { id: "openai/gpt-oss-20b:free", label: "GPT-OSS 20B", badge: "Free", modelName: "openai/gpt-oss-20b:free" },
    ],
  },
  {
    id: "deepseek",
    label: "DeepSeek",
    external: true,
    envKeyName: "DEEPSEEK_API_KEY",
    noticeName: "DeepSeek",
    isAvailable: () => Boolean(process.env.DEEPSEEK_API_KEY || process.env.OPENROUTER_API_KEY),
    versions: [
      { id: "deepseek-chat", label: "DeepSeek V3", badge: "General", modelName: "deepseek-chat", openRouterFallback: "deepseek/deepseek-chat-v3-0324:free", isDefault: true },
      { id: "deepseek-reasoner", label: "DeepSeek R1", badge: "Reasoning", modelName: "deepseek-reasoner", openRouterFallback: "deepseek/deepseek-r1:free" },
    ],
  },
  {
    id: "chatgpt",
    label: "ChatGPT",
    external: true,
    envKeyName: "OPENAI_API_KEY",
    noticeName: "OpenAI",
    isAvailable: () => Boolean(process.env.OPENAI_API_KEY || process.env.OPENROUTER_API_KEY),
    versions: [
      { id: "gpt-4.1-mini", label: "GPT-4.1 Mini", badge: "Fast", modelName: "gpt-4.1-mini", openRouterFallback: "openai/gpt-oss-20b:free", isDefault: true },
      { id: "gpt-4o-mini", label: "GPT-4o Mini", badge: "Compact", modelName: "gpt-4o-mini", openRouterFallback: "openai/gpt-oss-20b:free" },
    ],
  },
  {
    id: "venice",
    label: "Unfiltered AI",
    external: true,
    envKeyName: "VENICE_API_KEY",
    noticeName: "Venice AI",
    isAvailable: () => Boolean(process.env.VENICE_API_KEY || process.env.VENICE_INFERENCE_KEY),
    versions: [
      { id: "zai-org-glm-5-2", label: "GLM 5.2", badge: "Default", modelName: "zai-org-glm-5-2", isDefault: true },
      { id: "llama-3.3-70b", label: "Llama 3.3 70B", badge: "70B", modelName: "llama-3.3-70b" },
      { id: "mistral-31-24b", label: "Mistral 3.1 24B", badge: "24B", modelName: "mistral-31-24b" },
      { id: "deepseek-r1-671b", label: "DeepSeek R1 671B", badge: "Reasoning", modelName: "deepseek-r1-671b" },
    ],
  },
];

function getPublicAiCatalog() {
  return AI_CATALOG.map((p) => ({
    id: p.id,
    label: p.label,
    builtIn: Boolean(p.builtIn),
    external: Boolean(p.external),
    envKeyName: p.envKeyName,
    noticeName: p.noticeName,
    available: p.isAvailable(),
    versions: p.versions.map((v) => ({
      id: v.id,
      label: v.label,
      badge: v.badge,
      isDefault: Boolean(v.isDefault),
    })),
  }));
}

function isDailyQuotaError(err) {
  const msg = String(err?.message || err || "");
  return /PerDay|GenerateRequestsPerDay|daily/i.test(msg);
}

function isTransientAiError(err) {
  const msg = String(err?.message || err || "");
  return /\b(503|429|UNAVAILABLE|RESOURCE_EXHAUSTED|overloaded|high demand|ECONNRESET|ETIMEDOUT|timeout)\b/i.test(msg);
}

function isKeyConfigError(err) {
  const msg = String(err?.message || err || "");
  return /\b(401|403|PERMISSION_DENIED|API_KEY_INVALID|invalid.*api.?key|Unauthorized|Authentication)\b/i.test(msg);
}

async function generateGeminiWithRetry(ai, modelName, contents, config) {
  const delays = [0, 750, 1600];
  let lastErr = null;
  for (let i = 0; i < delays.length; i++) {
    if (delays[i] > 0) await new Promise((r) => setTimeout(r, delays[i]));
    try {
      const res = await ai.models.generateContent({
        model: modelName,
        contents,
        config,
      });
      return res;
    } catch (err) {
      lastErr = err;
      if (isKeyConfigError(err) || isDailyQuotaError(err) || !isTransientAiError(err)) throw err;
    }
  }
  throw lastErr;
}

async function callOpenAICompatibleChat(endpoint, apiKey, modelName, systemInstruction, messages, extraHeaders = {}) {
  const payloadMessages = [
    { role: "system", content: systemInstruction },
    ...messages.map((m) => ({
      role: m.role === "assistant" ? "assistant" : "user",
      content: m.imageDataUrl ? [{ type: "text", text: m.content }, { type: "image_url", image_url: { url: m.imageDataUrl } }] : m.content,
    })),
  ];
  const res = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      ...extraHeaders,
    },
    body: JSON.stringify({
      model: modelName,
      messages: payloadMessages,
      temperature: 0.7,
    }),
    signal: AbortSignal.timeout(60000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg = data?.error?.message || `HTTP ${res.status}`;
    const err = new Error(errMsg);
    err.httpStatus = res.status;
    throw err;
  }
  return data?.choices?.[0]?.message?.content || "";
}

fastify.get("/api/ai/models", async (_req, reply) => {
  reply.header("Cache-Control", "public, max-age=300, s-maxage=1800");
  return {
    success: true,
    providers: getPublicAiCatalog(),
  };
});

fastify.post("/api/ai/chat", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    // AI is account-only so users cannot reset limits by changing browser IDs or storage.
    const userId = await getAuthUserId(req, reply);
    const aiRl = checkRouteRateLimit(`ai:${userId}`, 20, 60_000);
    if (!aiRl.ok) {
      reply.header("Retry-After", String(aiRl.retryAfterSec));
      reply.code(429);
      return { success: false, error: "Too many AI requests. Please wait a few seconds before sending another message." };
    }

    const body = req.body || {};
    const prompt = typeof body.prompt === "string" ? body.prompt.trim() : "";
    const imageDataUrl = typeof body.imageDataUrl === "string" && /^data:image\/(jpeg|png|webp);base64,/.test(body.imageDataUrl) && body.imageDataUrl.length <= 4_000_000 ? body.imageDataUrl : "";
    if (!prompt && !imageDataUrl) {
      reply.code(400);
      return { success: false, error: "Enter a message first." };
    }
    if (prompt.length > 5000) {
      reply.code(413);
      return { success: false, error: "That message is too long. Keep it under 5,000 characters." };
    }

    const rawProvider = typeof body.model === "string" ? body.model.trim().toLowerCase() : "gemini";
    const provider = AI_CATALOG.find((p) => p.id === rawProvider) || AI_CATALOG[0];
    const requestedVersionId = typeof body.version === "string" ? body.version.trim() : "";
    const versionEntry =
      provider.versions.find((v) => v.id === requestedVersionId) ||
      provider.versions.find((v) => v.isDefault) ||
      provider.versions[0];

    // Validate provider credentials
    const geminiClient = getGeminiClient();
    const groqKey = process.env.GROQ_API_KEY || "";
    const openRouterKey = process.env.OPENROUTER_API_KEY || "";
    const deepseekKey = process.env.DEEPSEEK_API_KEY || "";
    const openAiKey = process.env.OPENAI_API_KEY || "";
    const veniceKey = process.env.VENICE_API_KEY || process.env.VENICE_INFERENCE_KEY || "";

    const isGeminiBacked = provider.id === "gemini" || provider.engine === "gemini";

    if (isGeminiBacked && !geminiClient) {
      reply.code(503);
      return { success: false, error: "Gemini isn't configured yet. Add GEMINI_API_KEY in Settings > Secrets." };
    }
    if (provider.id === "groq" && !groqKey) {
      reply.code(503);
      return { success: false, error: "Groq isn't connected yet. Add a free GROQ_API_KEY in Settings > Secrets." };
    }
    if (provider.id === "openrouter" && !openRouterKey) {
      reply.code(503);
      return { success: false, error: "OpenRouter Free Models aren't connected yet. Add a free OPENROUTER_API_KEY in Settings > Secrets." };
    }
    if (provider.id === "deepseek" && !deepseekKey && !openRouterKey) {
      reply.code(503);
      return { success: false, error: "DeepSeek isn't connected yet. Add DEEPSEEK_API_KEY or a free OPENROUTER_API_KEY in Settings > Secrets." };
    }
    if (provider.id === "chatgpt" && !openAiKey && !openRouterKey) {
      reply.code(503);
      return { success: false, error: "ChatGPT isn't connected yet. Add OPENAI_API_KEY or a free OPENROUTER_API_KEY in Settings > Secrets." };
    }
    if (provider.id === "venice" && !veniceKey) {
      reply.code(503);
      return { success: false, error: "Unfiltered AI isn't configured yet. Add VENICE_API_KEY in Settings > Secrets." };
    }

    const imageMatch = imageDataUrl ? imageDataUrl.match(/^data:(image\/(?:jpeg|png|webp));base64,(.+)$/) : null;
    const imageMimeType = imageMatch ? imageMatch[1] : "image/jpeg";
    const imageBase64 = imageMatch ? imageMatch[2] : "";

    // Sanitize multi-turn conversation history (optional)
    const rawHistory = Array.isArray(body.history) ? body.history.slice(-12) : [];
    const safeHistory = rawHistory
      .filter((h) => h && (h.role === "user" || h.role === "assistant" || h.role === "model") && typeof h.content === "string" && h.content.trim())
      .map((h) => ({
        role: h.role === "user" ? "user" : "assistant",
        content: h.content.trim().slice(0, 4000),
      }));
    const turnMessages = [
      ...safeHistory,
      {
        role: "user",
        content: prompt || "Inspect this image and help with what is shown.",
        ...(imageDataUrl ? { imageDataUrl, imageMimeType, imageBase64 } : {}),
      },
    ];

    const baseInstruction = [
      provider.systemPrompt ||
        "You are TSW AI, a modern, reliable, and helpful assistant built into TSW v2. Answer clearly, concisely, and accurately. Help with schoolwork, coding, trivia questions, writing, or everyday questions. Give working code examples when asked and explain concepts patiently.",
      versionEntry.systemPromptExtra || "",
      imageDataUrl
        ? "An image or screen capture is attached. Carefully read any visible text, code, math equations, errors, UI elements, or diagrams in the image, and answer clearly based on what you see."
        : "",
    ]
      .filter(Boolean)
      .join(" ");
    const systemInstruction = baseInstruction;

    let replyText = "";
    let usedModel = versionEntry.modelName;
    let usedLabel = `${provider.label} · ${versionEntry.label}`;

    // Route screen-vision requests through Gemini when the selected provider is text-only and Gemini is available
    const providerSupportsNativeVision =
      isGeminiBacked ||
      (provider.id === "chatgpt" && Boolean(openAiKey));
    const routeVisionViaGemini = Boolean(imageDataUrl && !providerSupportsNativeVision && geminiClient);

    if (isGeminiBacked || routeVisionViaGemini) {
      const targetModelName = routeVisionViaGemini ? "gemini-3.5-flash-lite" : versionEntry.modelName;
      const targetThinkingLevel = routeVisionViaGemini ? ThinkingLevel.MEDIUM : (versionEntry.thinkingLevel || ThinkingLevel.LOW);
      if (routeVisionViaGemini) {
        usedModel = targetModelName;
        usedLabel = "Gemini · 3.5 Flash Lite (Vision)";
      }
      const geminiContents = turnMessages.map((m) => ({
        role: m.role === "assistant" ? "model" : "user",
        parts: m.imageBase64
          ? [
              { text: m.content || "Inspect this image and help with what is shown." },
              { inlineData: { mimeType: m.imageMimeType || "image/jpeg", data: m.imageBase64 } },
            ]
          : [{ text: m.content }],
      }));
      const primaryConfig = {
        systemInstruction,
        thinkingConfig: { thinkingLevel: targetThinkingLevel },
        ...(versionEntry.useUrlContext ? { tools: [{ urlContext: {} }] } : {}),
      };
      try {
        const res = await generateGeminiWithRetry(geminiClient, targetModelName, geminiContents, primaryConfig);
        replyText = res.text || "";
      } catch (primaryErr) {
        if (isKeyConfigError(primaryErr)) {
          reply.code(403);
          throw new Error("Gemini API key check failed. Please check GEMINI_API_KEY in Settings > Secrets.");
        }
        // Fallback between free-tier Gemini models on quota exhaustion or transient 503 overload
        const fallbackAlt = targetModelName === "gemini-3.5-flash-lite"
          ? { modelName: "gemini-4-hydrogen", label: "4 Hydrogen", thinkingLevel: ThinkingLevel.LOW }
          : { modelName: "gemini-3.5-flash-lite", label: "3.5 Flash Lite", thinkingLevel: ThinkingLevel.LOW };
        req.log.warn({ err: primaryErr.message }, `Gemini ${targetModelName} unavailable, trying ${fallbackAlt.modelName}`);
        try {
          const fallbackRes = await generateGeminiWithRetry(geminiClient, fallbackAlt.modelName, geminiContents, {
            systemInstruction,
            thinkingConfig: { thinkingLevel: fallbackAlt.thinkingLevel },
            ...(versionEntry.useUrlContext ? { tools: [{ urlContext: {} }] } : {}),
          });
          replyText = fallbackRes.text || "";
          usedModel = fallbackRes ? fallbackAlt.modelName : usedModel;
          usedLabel = routeVisionViaGemini
            ? `Gemini · ${fallbackAlt.label} (Vision)`
            : `${provider.label} · ${fallbackAlt.label}`;
        } catch (fallbackErr) {
          if (isKeyConfigError(fallbackErr)) {
            reply.code(403);
            throw new Error("Gemini API key check failed. Please check GEMINI_API_KEY in Settings > Secrets.");
          }
          if (isTransientAiError(fallbackErr)) {
            reply.code(503);
            throw new Error("Gemini free servers are temporarily busy. Please try again in a few seconds.");
          }
          throw new Error(primaryErr.message || fallbackErr.message || "Gemini service temporarily unavailable");
        }
      }
    } else if (provider.id === "groq") {
      replyText = await callOpenAICompatibleChat(
        "https://api.groq.com/openai/v1/chat/completions",
        groqKey,
        versionEntry.modelName,
        systemInstruction,
        turnMessages
      );
    } else if (provider.id === "openrouter") {
      replyText = await callOpenAICompatibleChat(
        "https://openrouter.ai/api/v1/chat/completions",
        openRouterKey,
        versionEntry.modelName,
        systemInstruction,
        turnMessages,
        { "X-Title": "TSW v2" }
      );
    } else if (provider.id === "deepseek") {
      if (deepseekKey) {
        replyText = await callOpenAICompatibleChat(
          "https://api.deepseek.com/chat/completions",
          deepseekKey,
          versionEntry.modelName,
          systemInstruction,
          turnMessages
        );
      } else {
        const freeSlug = versionEntry.openRouterFallback || "deepseek/deepseek-chat-v3-0324:free";
        replyText = await callOpenAICompatibleChat(
          "https://openrouter.ai/api/v1/chat/completions",
          openRouterKey,
          freeSlug,
          systemInstruction,
          turnMessages,
          { "X-Title": "TSW v2" }
        );
        usedModel = freeSlug;
        usedLabel = `DeepSeek · ${versionEntry.label} (Free)`;
      }
    } else if (provider.id === "chatgpt") {
      if (openAiKey) {
        replyText = await callOpenAICompatibleChat(
          "https://api.openai.com/v1/chat/completions",
          openAiKey,
          versionEntry.modelName,
          systemInstruction,
          turnMessages
        );
      } else {
        const freeSlug = versionEntry.openRouterFallback || "openai/gpt-oss-20b:free";
        replyText = await callOpenAICompatibleChat(
          "https://openrouter.ai/api/v1/chat/completions",
          openRouterKey,
          freeSlug,
          systemInstruction,
          turnMessages,
          { "X-Title": "TSW v2" }
        );
        usedModel = freeSlug;
        usedLabel = `ChatGPT · GPT-OSS 20B (Free)`;
      }
    } else if (provider.id === "venice") {
      try {
        replyText = await callOpenAICompatibleChat(
          "https://api.venice.ai/api/v1/chat/completions",
          veniceKey,
          versionEntry.modelName,
          systemInstruction,
          turnMessages
        );
      } catch (vErr) {
        if (vErr.httpStatus === 401 || vErr.httpStatus === 403) {
          reply.code(503);
          throw new Error("The Venice API key in Settings > Secrets was rejected (HTTP " + vErr.httpStatus + "). Please check VENICE_API_KEY in Settings > Secrets.");
        }
        throw vErr;
      }
    }

    if (!replyText || !replyText.trim()) {
      reply.code(502);
      return { success: false, error: `${provider.label} returned an empty answer. Please try rephrasing your message.` };
    }

    return {
      success: true,
      reply: replyText.trim(),
      provider: provider.id,
      version: versionEntry.id,
      model: usedModel,
      modelLabel: usedLabel,
    };
  } catch (err) {
    req.log.error(err, "TSW AI chat error");
    if (!reply.statusCode || reply.statusCode < 400) reply.code(500);
    return { success: false, error: err.message || "AI is temporarily unavailable. Please try again later." };
  }
});

// Music Lyrics Lookup Route (cached, allowlisted LRCLIB upstream)
const lyricsCache = new Map<string, { data: any; expiresAt: number }>();
function cleanTrackQuery(raw: string): string {
  return String(raw || "")
    .replace(/\s*[\(\[](?:official|audio|video|lyric|lyrics|visualizer|explicit|clean|prod\.?[^\)\]]*|feat\.?[^\)\]]*|ft\.?[^\)\]]*|remaster(?:ed)?|hq|hd|slowed|reverb|sped up)[^\)\]]*[\)\]]/gi, " ")
    .replace(/\s+(?:feat\.|ft\.)\s+.+$/i, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 140);
}
fastify.get("/api/music/lyrics", async (req, reply) => {
  reply.header("Cache-Control", "public, max-age=300");
  try {
    const q = (req.query || {}) as Record<string, any>;
    const rawTitle = String(q.title || "").trim().slice(0, 160);
    const rawArtist = String(q.artist || "").trim().slice(0, 140);
    const durationNum = Number(q.duration);
    const duration = Number.isFinite(durationNum) && durationNum > 0 && durationNum < 36000 ? Math.round(durationNum) : 0;

    if (!rawTitle) {
      reply.code(400);
      return { success: false, found: false, error: "Track title is required." };
    }

    const cleanTitle = cleanTrackQuery(rawTitle) || rawTitle;
    const cleanArtist = cleanTrackQuery(rawArtist) || rawArtist;
    const cacheKey = `${cleanTitle.toLowerCase()}::${cleanArtist.toLowerCase()}::${duration}`;
    const now = Date.now();
    const cached = lyricsCache.get(cacheKey);
    if (cached && cached.expiresAt > now) {
      return cached.data;
    }

    const fetchLrc = async (endpoint: "/api/get" | "/api/search", params: Record<string, string>) => {
      const qs = new URLSearchParams(params);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5500);
      try {
        const res = await fetch(`https://lrclib.net${endpoint}?${qs.toString()}`, {
          headers: { "User-Agent": "TSW-Music/2.0", Accept: "application/json" },
          signal: controller.signal,
        });
        if (!res.ok) return null;
        return await res.json();
      } catch {
        return null;
      } finally {
        clearTimeout(timer);
      }
    };

    let match: any = null;
    if (cleanArtist) {
      const exactParams: Record<string, string> = { track_name: cleanTitle, artist_name: cleanArtist };
      if (duration) exactParams.duration = String(duration);
      match = await fetchLrc("/api/get", exactParams);
    }

    if (!match || (!match.syncedLyrics && !match.plainLyrics && !match.instrumental)) {
      const searchParams: Record<string, string> = { track_name: cleanTitle };
      if (cleanArtist) searchParams.artist_name = cleanArtist;
      let list = await fetchLrc("/api/search", searchParams);
      if ((!Array.isArray(list) || !list.length) && cleanTitle) {
        list = await fetchLrc("/api/search", { q: cleanArtist ? `${cleanTitle} ${cleanArtist}` : cleanTitle });
      }
      if (Array.isArray(list) && list.length) {
        const scored = list
          .filter((item: any) => item && (item.syncedLyrics || item.plainLyrics || item.instrumental))
          .sort((a: any, b: any) => {
            const aSync = a.syncedLyrics ? 2 : a.plainLyrics ? 1 : 0;
            const bSync = b.syncedLyrics ? 2 : b.plainLyrics ? 1 : 0;
            if (bSync !== aSync) return bSync - aSync;
            if (duration) {
              const aDiff = Math.abs((Number(a.duration) || duration) - duration);
              const bDiff = Math.abs((Number(b.duration) || duration) - duration);
              return aDiff - bDiff;
            }
            return 0;
          });
        match = scored[0] || null;
      }
    }

    const result = match && (match.syncedLyrics || match.plainLyrics || match.instrumental)
      ? {
          success: true,
          found: true,
          instrumental: !!match.instrumental,
          syncedLyrics: typeof match.syncedLyrics === "string" && match.syncedLyrics.trim() ? match.syncedLyrics : null,
          plainLyrics: typeof match.plainLyrics === "string" && match.plainLyrics.trim() ? match.plainLyrics : null,
          trackName: typeof match.trackName === "string" ? match.trackName : cleanTitle,
          artistName: typeof match.artistName === "string" ? match.artistName : cleanArtist,
        }
      : {
          success: true,
          found: false,
          instrumental: false,
          syncedLyrics: null,
          plainLyrics: null,
        };

    if (lyricsCache.size > 200) {
      const oldestKey = lyricsCache.keys().next().value;
      if (oldestKey) lyricsCache.delete(oldestKey);
    }
    lyricsCache.set(cacheKey, { data: result, expiresAt: now + (result.found ? 15 * 60 * 1000 : 3 * 60 * 1000) });
    return result;
  } catch (err) {
    req.log.error(err, "Music lyrics lookup failed");
    return { success: true, found: false, instrumental: false, syncedLyrics: null, plainLyrics: null };
  }
});

// Friends & Chat API Routes
fastify.get("/api/users/search", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const q = (req.query?.q || "").toString();
		const results = await searchUsers(q, userId);
		return { success: true, users: results };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Autocomplete list of all registered users for @ mentions (short in-memory cache)
let mentionsCache: { users: any[]; expiresAt: number } | null = null;
fastify.get("/api/users/mentions", async (req, reply) => {
	reply.header("Cache-Control", "private, max-age=30");
	try {
		const now = Date.now();
		if (mentionsCache && mentionsCache.expiresAt > now) {
			return { success: true, users: mentionsCache.users };
		}
		const users = await getAllMentionsList();
		mentionsCache = { users, expiresAt: now + 45000 };
		return { success: true, users };
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to load mention users" };
	}
});

// Real-Time Server Version and Boot Identifier (for update notification popup)
fastify.get("/api/system/version", async (req, reply) => {
	reply.header("Cache-Control", "no-store, no-cache, must-revalidate");
	return {
		success: true,
		version: APP_VERSION,
		bootTime: SERVER_BOOT_TIME,
		timestamp: Date.now()
	};
});

// View a member's profile by ID or by query param (?id= or ?uname=)
fastify.get("/api/users/profile", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const q = req.query || {};
		const lookup = q.id || q.uname || q.username;
		if (!lookup) {
			reply.code(400);
			return { success: false, error: "Missing user identifier" };
		}
		const profile = await getUserProfileCard(lookup);
		return { success: true, profile, user: profile };
	} catch (err) {
		reply.code(404);
		return { success: false, error: err.message || "User not found" };
	}
});

// View a member's full profile by route param (Avatar, Username, Created Date, All Roles, Bio)
fastify.get("/api/users/:id/profile", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const target = req.params.id;
		const profile = await getUserProfileCard(target);
		return { success: true, profile, user: profile };
	} catch (err) {
		reply.code(404);
		return { success: false, error: err.message || "User not found" };
	}
});

// Update current user's profile bio in Cloud SQL
fastify.put("/api/users/me/bio", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const body = req.body || {};
		const bio = (body.bio || "").toString();
		const res = await updateUserBio(userId, bio);
		return { success: true, bio: res.bio };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message || "Failed to update bio" };
	}
});

// Account Security Routes (Email, Password, Active Sessions)
fastify.put("/api/users/me/email", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const body = req.body || {};
		const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
		const email = typeof body.email === "string" ? body.email : "";
		const res = await updateUserEmail(session.userId, currentPassword, email);
		const badgeInfo = await computeUserBadges(session.userId);
		return { success: true, email: res.email, hasRealEmail: res.hasRealEmail, badges: badgeInfo.badges, stats: badgeInfo.stats };
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to update email" };
	}
});

fastify.put("/api/users/me/password", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const body = req.body || {};
		const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
		const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
		await updateUserPassword(session.userId, currentPassword, newPassword, session.jti);
		return { success: true, message: "Password updated and other active sessions signed out." };
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to update password" };
	}
});

fastify.get("/api/users/me/sessions", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const sessions = await getActiveUserSessions(session.userId, session.jti);
		return { success: true, sessions };
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to load active sessions" };
	}
});

fastify.delete("/api/users/me/sessions/:sessionId", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const sessionId = (req.params.sessionId || "").toString().trim();
		const res = await revokeSessionById(session.userId, sessionId);
		return { success: true, revokedId: res.revokedId, revokedCurrent: !!session.jti && session.jti === res.revokedId };
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to revoke session" };
	}
});

fastify.post("/api/users/me/sessions/revoke-others", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		await revokeOtherSessions(session.userId, session.jti);
		return { success: true };
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to revoke other sessions" };
	}
});

fastify.delete("/api/users/me", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const res = await scheduleAccountDeletion(session.userId);
		return {
			success: true,
			requestedAt: res.requestedAt,
			deleteAfter: res.deleteAfter,
			message: "Profile scheduled for permanent deletion. All data will be erased after 7 days and cannot be recovered.",
		};
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to delete profile" };
	}
});

fastify.get("/api/users/me/data-summary", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const summary = await getUserDataSummary(session.userId);
		return { success: true, summary };
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to load data summary" };
	}
});

fastify.post("/api/users/me/reset-data", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const session = await getAuthSession(req, reply);
		const res = await resetUserDataKeepProfile(session.userId);
		return {
			success: true,
			profiles: res.profiles,
			message: "All saved data has been cleared and reset to default. Your profile was kept intact.",
		};
	} catch (err) {
		if (!reply.statusCode || reply.statusCode < 400) {
			reply.code(err.message.includes("Authentication") || err.message.includes("Session") ? 401 : 400);
		}
		return { success: false, error: err.message || "Failed to reset data" };
	}
});

// Log proxy/search lookup for signed-in accounts only (visible to Owner in Admin Console)
fastify.post("/api/browsing/log", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		if (!token) return { success: true, logged: false };
		const session = await validateSessionToken(token);
		if (!session || !session.userId) return { success: true, logged: false };
		const body = req.body || {};
		const query = typeof body.query === "string" ? body.query.trim() : "";
		const url = typeof body.url === "string" ? body.url.trim() : "";
		const blockedVip = !!body.blockedVip;
		if (!query && !url) return { success: true, logged: false };
		await recordUserBrowsingActivity(session.userId, session.username || "Voyager", query, url, blockedVip);
		return { success: true, logged: true };
	} catch (err) {
		req.log.error(err);
		return { success: false };
	}
});

// Periodically purge accounts whose 7-day deletion window has elapsed
setTimeout(() => { purgeExpiredAccountDeletions().catch(() => {}); }, 8000);
setInterval(() => { purgeExpiredAccountDeletions().catch(() => {}); }, 6 * 60 * 60 * 1000).unref();

// Check unread DM notifications for active user
fastify.get("/api/chat/notifications", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		if (!token) {
			return { success: true, totalUnread: 0, bySender: {} };
		}
		const session = await validateSessionToken(token);
		if (!session || !session.userId) {
			return { success: true, totalUnread: 0, bySender: {} };
		}
		const notifs = await getUnreadNotifications(session.userId);
		return { success: true, ...notifs };
	} catch (err) {
		return { success: false, totalUnread: 0, bySender: {} };
	}
});

// Friend Requests: Incoming pending requests
fastify.get("/api/friends/requests", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const requests = await getIncomingFriendRequests(userId);
		return { success: true, requests };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Friend Requests: Accept request
fastify.post("/api/friends/accept/:requesterId", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const requesterId = parseInt(req.params.requesterId, 10);
		if (isNaN(requesterId)) {
			reply.code(400);
			return { success: false, error: "Invalid requester ID" };
		}
		const result = await acceptFriendRequest(userId, requesterId);
		wsSendToUsers([userId, requesterId], { type: "chat:friends:changed" });
		return { success: true, friend: result.friend };
	} catch (err) {
		reply.code(reply.statusCode >= 400 ? reply.statusCode : 400);
		return { success: false, error: err.message };
	}
});

// Friend Requests: Decline request
fastify.post("/api/friends/decline/:requesterId", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const requesterId = parseInt(req.params.requesterId, 10);
		if (isNaN(requesterId)) {
			reply.code(400);
			return { success: false, error: "Invalid requester ID" };
		}
		await declineFriendRequest(userId, requesterId);
		wsSendToUsers([userId, requesterId], { type: "chat:friends:changed" });
		return { success: true };
	} catch (err) {
		reply.code(reply.statusCode >= 400 ? reply.statusCode : 400);
		return { success: false, error: err.message };
	}
});

fastify.get("/api/friends", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const list = await getFriendsList(userId);
		return { success: true, friends: list };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

fastify.post("/api/friends", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const body = req.body || {};
		const username = (body.username || "").trim();
		if (!username) {
			reply.code(400);
			return { success: false, error: "Please enter a username to add" };
		}
		const friend = await addFriend(userId, username);
		if (friend && friend.friendId) {
			wsSendToUsers([userId, Number(friend.friendId)], { type: "chat:friends:changed" });
		}
		return { success: true, status: friend?.status || "pending", friend };
	} catch (err) {
		const code = reply.statusCode >= 400 ? reply.statusCode : (err.message.includes("not found") ? 404 : 400);
		reply.code(code);
		return { success: false, error: err.message };
	}
});

fastify.delete("/api/friends/:friendId", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const friendId = parseInt(req.params.friendId, 10);
		if (isNaN(friendId)) {
			reply.code(400);
			return { success: false, error: "Invalid friend ID" };
		}
		await removeFriend(userId, friendId);
		wsSendToUsers([userId, friendId], { type: "chat:friends:changed" });
		return { success: true };
	} catch (err) {
		reply.code(reply.statusCode >= 400 ? reply.statusCode : 400);
		return { success: false, error: err.message };
	}
});

fastify.get("/api/messages/:friendId", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const friendId = parseInt(req.params.friendId, 10);
		if (isNaN(friendId)) {
			reply.code(400);
			return { success: false, error: "Invalid friend ID" };
		}
		const messages = await getDirectMessages(userId, friendId);
		getUnreadNotifications(userId).then((notifs) => {
			wsSendToUser(userId, { type: "chat:notifications", success: true, ...notifs });
		}).catch(() => {});
		return { success: true, messages };
	} catch (err) {
		reply.code(reply.statusCode >= 400 ? reply.statusCode : 400);
		return { success: false, error: err.message };
	}
});

fastify.post("/api/messages/:friendId", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const dmRl = checkRouteRateLimit(`dm:${userId}`, 30, 60_000);
		if (!dmRl.ok) {
			reply.header("Retry-After", String(dmRl.retryAfterSec));
			reply.code(429);
			return { success: false, error: "You're sending messages too quickly. Please wait a moment." };
		}
		const friendId = parseInt(req.params.friendId, 10);
		const body = req.body || {};
		const content = (body.content || "").toString().trim();
		if (isNaN(friendId) || friendId <= 0) {
			reply.code(400);
			return { success: false, error: "Invalid friend ID" };
		}
		if (friendId === userId) {
			reply.code(400);
			return { success: false, error: "You cannot send direct messages to yourself." };
		}
		if (!content) {
			reply.code(400);
			return { success: false, error: "Message cannot be empty" };
		}
		if (content.length > 4000) {
			reply.code(413);
			return { success: false, error: "Message is too long (max 4,000 characters)" };
		}
		const replyToId = body.replyToId ? parseInt(String(body.replyToId), 10) : null;
		const message = await sendDirectMessage(userId, friendId, content, {
			replyToId: Number.isInteger(replyToId) && replyToId > 0 ? replyToId : null,
		});
		const dmCtx = `${Math.min(userId, friendId)}-${Math.max(userId, friendId)}`;
		wsClearUserTypingInContext(userId, "dm", dmCtx);
		wsSendToUsers([userId, friendId], {
			type: "chat:dm:message",
			senderId: userId,
			receiverId: friendId,
			message,
		});
		getUnreadNotifications(friendId).then((notifs) => {
			wsSendToUser(friendId, { type: "chat:notifications", success: true, ...notifs });
		}).catch(() => {});
		return { success: true, message };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Public Channels API Routes (chat-1, chat-2, media, announcements)
fastify.get("/api/public-messages", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const channels = await getAllPublicMessages();
		return { success: true, channels };
	} catch (err) {
		reply.code(503);
		return { success: false, retryable: true, error: err?.message || "Could not load chat channels right now." };
	}
});

fastify.get("/api/public-messages/:channel", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const rawChannel = (req.params.channel || "chat-1").toString().trim().toLowerCase();
		const channel = VALID_PUBLIC_CHANNELS.has(rawChannel) ? rawChannel : "chat-1";
		const messages = await getPublicMessages(channel);
		return { success: true, channel, messages };
	} catch (err) {
		reply.code(503);
		return { success: false, retryable: true, error: err?.message || "Could not load channel messages right now." };
	}
});

fastify.post("/api/public-messages/:channel", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const pubRl = checkRouteRateLimit(`pub:${getClientIpKey(req)}`, 30, 60_000);
		if (!pubRl.ok) {
			reply.header("Retry-After", String(pubRl.retryAfterSec));
			reply.code(429);
			return { success: false, error: "Slow down! Please wait a moment before sending another message." };
		}
		const rawChannel = (req.params.channel || "chat-1").toString().trim().toLowerCase();
		const channel = VALID_PUBLIC_CHANNELS.has(rawChannel) ? rawChannel : "chat-1";
		let userId = null;
		const token = extractBearerToken(req);
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) {
				const existingUser = await getUserById(session.userId);
				if (existingUser) {
					userId = existingUser.id;
				}
			}
			if (!userId) {
				const verified = await verifyAuth(req.headers.authorization).catch(() => null);
				if (verified && verified.dbUserId) {
					userId = verified.dbUserId;
				}
			}
			if (!userId) {
				reply.code(401);
				return { success: false, error: "Your session expired. Please sign in again." };
			}
		}

		// Allow guest posting in community channels (chat-1, chat-2, media)
		if (!userId) {
			if (channel === "announcements") {
				reply.code(401);
				return { success: false, error: "Only the Owner (Alex Dalbey) can post in #announcements." };
			}
			const clientId = (req.headers["x-client-id"] || req.body?.clientId || "").toString().trim() || ("guest_" + Math.random().toString(36).substring(2, 9));
			const guestName = (req.body?.guestName || req.body?.username || "Guest").toString().slice(0, 30).trim() || "Guest";
			const guestUser = await getOrCreateGuestUser(clientId, guestName);
			userId = guestUser.id;
		}

		const body = req.body || {};
		const content = (body.content || "").toString().trim();
		const mediaId = body.mediaId ? String(body.mediaId).trim() : null;
		const replyToId = body.replyToId ? parseInt(String(body.replyToId), 10) : null;
		if (mediaId && channel !== "media") {
			reply.code(400);
			return { success: false, error: "Pictures can only be sent in #media." };
		}
		if (!content && !mediaId) {
			reply.code(400);
			return { success: false, error: "Message cannot be empty" };
		}
		if (content.length > 4000) {
			reply.code(413);
			return { success: false, error: "Message is too long (max 4,000 characters)" };
		}
		const message = await sendPublicMessage(channel, userId, content, {
			replyToId: Number.isInteger(replyToId) && replyToId > 0 ? replyToId : null,
			mediaId,
		});
		wsClearUserTypingInContext(userId, "public", channel);
		wsBroadcastPublic(channel, {
			type: "chat:public:message",
			channel,
			message,
		});
		return { success: true, message };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// #media-only picture upload & binary image serving
fastify.post("/api/chat/media", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const mediaRl = checkRouteRateLimit(`media:${getClientIpKey(req)}`, 15, 60_000);
		if (!mediaRl.ok) {
			reply.header("Retry-After", String(mediaRl.retryAfterSec));
			reply.code(429);
			return { success: false, error: "You're uploading pictures too fast. Please wait a moment." };
		}
		const body = req.body || {};
		const channel = String(body.channel || "").trim().toLowerCase();
		if (channel !== "media") {
			reply.code(400);
			return { success: false, error: "Pictures can only be uploaded in #media." };
		}
		let userId = null;
		const token = extractBearerToken(req);
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) {
				const existingUser = await getUserById(session.userId);
				if (existingUser) userId = existingUser.id;
			}
			if (!userId) {
				const verified = await verifyAuth(req.headers.authorization).catch(() => null);
				if (verified && verified.dbUserId) userId = verified.dbUserId;
			}
			if (!userId) {
				reply.code(401);
				return { success: false, error: "Your session expired. Please sign in again." };
			}
		} else {
			const clientId = (req.headers["x-client-id"] || body.clientId || "").toString().trim() || ("guest_" + Math.random().toString(36).substring(2, 9));
			const guestName = (body.guestName || "Guest").toString().slice(0, 30).trim() || "Guest";
			const guestUser = await getOrCreateGuestUser(clientId, guestName);
			userId = guestUser.id;
		}
		const moderation = await getUserModerationState(userId);
		if (moderation.banned) {
			reply.code(403);
			return { success: false, error: "Your account is banned from TSW chat." };
		}
		if (moderation.chatTimeoutUntil && new Date(moderation.chatTimeoutUntil).getTime() > Date.now()) {
			reply.code(403);
			return { success: false, error: "You are currently timed out from public chat." };
		}
		const saved = await saveChatMedia(userId, String(body.dataUrl || ""));
		return { success: true, mediaId: saved.id, url: saved.url, mimeType: saved.mimeType, sizeBytes: saved.sizeBytes };
	} catch (err) {
		reply.code(authErrorStatus(err, reply, 400));
		return { success: false, error: err?.message || "Could not upload picture." };
	}
});

fastify.get("/api/chat/media/:id", async (req, reply) => {
	try {
		const id = String(req.params.id || "").trim();
		const media = await getChatMediaById(id);
		if (!media) {
			reply.code(404);
			return { success: false, error: "Picture not found" };
		}
		reply.header("Content-Type", media.mimeType);
		reply.header("X-Content-Type-Options", "nosniff");
		reply.header("Content-Security-Policy", "default-src 'none'; sandbox");
		reply.header("Cache-Control", "public, max-age=31536000, immutable");
		return reply.send(media.buffer);
	} catch {
		reply.code(500);
		return { success: false, error: "Could not load picture" };
	}
});

// Forward any public or DM message to a channel or friend (enforces #media-only for pictures)
fastify.post("/api/chat/forward", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const fwdRl = checkRouteRateLimit(`fwd:${getClientIpKey(req)}`, 25, 60_000);
		if (!fwdRl.ok) {
			reply.header("Retry-After", String(fwdRl.retryAfterSec));
			reply.code(429);
			return { success: false, error: "Slow down! Please wait a moment before forwarding again." };
		}
		const body = req.body || {};
		const sourceType = body.sourceType === "dm" ? "dm" : body.sourceType === "public" ? "public" : null;
		const targetType = body.targetType === "dm" ? "dm" : body.targetType === "public" ? "public" : null;
		const sourceId = parseInt(String(body.sourceId || ""), 10);
		if (!sourceType || !targetType || !Number.isInteger(sourceId) || sourceId < 1) {
			reply.code(400);
			return { success: false, error: "Invalid forward request." };
		}

		let userId = null;
		const token = extractBearerToken(req);
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) {
				const existingUser = await getUserById(session.userId);
				if (existingUser) userId = existingUser.id;
			}
			if (!userId) {
				const verified = await verifyAuth(req.headers.authorization).catch(() => null);
				if (verified && verified.dbUserId) userId = verified.dbUserId;
			}
			if (!userId) {
				reply.code(401);
				return { success: false, error: "Your session expired. Please sign in again." };
			}
		} else {
			if (sourceType === "dm" || targetType === "dm") {
				reply.code(401);
				return { success: false, error: "Sign in to forward direct messages." };
			}
			const clientId = (req.headers["x-client-id"] || body.clientId || "").toString().trim() || ("guest_" + Math.random().toString(36).substring(2, 9));
			const guestName = (body.guestName || "Guest").toString().slice(0, 30).trim() || "Guest";
			const guestUser = await getOrCreateGuestUser(clientId, guestName);
			userId = guestUser.id;
		}

		const result = await forwardChatMessage(userId, {
			sourceType,
			sourceId,
			targetType,
			targetChannel: body.targetChannel ? String(body.targetChannel).trim().toLowerCase() : undefined,
			targetFriendId: body.targetFriendId ? parseInt(String(body.targetFriendId), 10) : undefined,
			note: body.note ? String(body.note) : undefined,
		});

		if (result.targetType === "public" && result.channel) {
			wsBroadcastPublic(result.channel, {
				type: "chat:public:message",
				channel: result.channel,
				message: result.message,
			});
		} else if (result.targetType === "dm" && result.friendId) {
			wsSendToUsers([userId, result.friendId], {
				type: "chat:dm:message",
				senderId: userId,
				receiverId: result.friendId,
				message: result.message,
			});
			getUnreadNotifications(result.friendId).then((notifs) => {
				wsSendToUser(result.friendId, { type: "chat:notifications", success: true, ...notifs });
			}).catch(() => {});
		}
		return { success: true, ...result };
	} catch (err) {
		reply.code(authErrorStatus(err, reply, 400));
		return { success: false, error: err?.message || "Could not forward message." };
	}
});

// Chat reactions, typing and online presence
fastify.post("/api/chat/reactions/:type/:id", async (req, reply) => {
  try {
    const userId = await getAuthUserId(req, reply);
    const type = req.params.type === "dm" ? "dm" : req.params.type === "public" ? "public" : null;
    const messageId = parseInt(req.params.id, 10);
    const emoji = (req.body?.emoji || "").toString();
    if (!type || !Number.isInteger(messageId) || messageId < 1) {
      reply.code(400);
      return { success: false, error: "Invalid message" };
    }
    const reactions = await toggleMessageReaction(userId, type, messageId, emoji);
    const wireReactions = reactions.map((r: any) => ({
      emoji: r.emoji,
      count: Number(r.count) || 0,
      userIds: Array.isArray(r.userIds) ? r.userIds : [],
    }));
    getMessageMetaForWs(type, messageId).then((meta) => {
      if (!meta) return;
      if (type === "public" && meta.channel) {
        wsBroadcastPublic(meta.channel, {
          type: "chat:reaction",
          messageType: "public",
          messageId,
          channel: meta.channel,
          reactions: wireReactions,
        });
      } else if (type === "dm" && meta.senderId && meta.receiverId) {
        wsSendToUsers([meta.senderId, meta.receiverId], {
          type: "chat:reaction",
          messageType: "dm",
          messageId,
          senderId: meta.senderId,
          receiverId: meta.receiverId,
          reactions: wireReactions,
        });
      }
    }).catch(() => {});
    return { success: true, reactions };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message || "Could not update reaction" };
  }
});

const presenceWriteThrottle = new Map<number, number>();
async function touchChatPresenceThrottled(userId: number) {
  const now = Date.now();
  const last = presenceWriteThrottle.get(userId) || 0;
  if (now - last < 30000) return;
  if (presenceWriteThrottle.size > 2000) presenceWriteThrottle.clear();
  presenceWriteThrottle.set(userId, now);
  await updateChatPresence(userId);
}

fastify.post("/api/chat/presence", async (req, reply) => {
  try {
    const userId = await getAuthUserId(req, reply);
    await touchChatPresenceThrottled(userId);
    return { success: true };
  } catch (err) {
    reply.code(authErrorStatus(err, reply, 401));
    return { success: false, error: err.message || "Sign in to update presence" };
  }
});

// Combined background pulse (presence + unread DM notifications) in 1 request
fastify.post("/api/chat/pulse", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    const token = extractBearerToken(req);
    if (!token) {
      return { success: true, authenticated: false, totalUnread: 0, bySender: {} };
    }
    const session = await validateSessionToken(token);
    if (!session || !session.userId) {
      return { success: true, authenticated: false, totalUnread: 0, bySender: {} };
    }
    const moderation = await getUserModerationState(session.userId);
    if (moderation.banned) {
      reply.code(403);
      return { success: false, error: "This account has been banned from TSW." };
    }
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const updatePresence = body.updatePresence !== false;
    const [, notifs] = await Promise.all([
      updatePresence ? touchChatPresenceThrottled(session.userId).catch(() => {}) : Promise.resolve(),
      getUnreadNotifications(session.userId).catch(() => ({ totalUnread: 0, bySender: {} })),
    ]);
    return {
      success: true,
      authenticated: true,
      totalUnread: notifs.totalUnread || 0,
      bySender: notifs.bySender || {},
    };
  } catch (err) {
    return { success: false, authenticated: false, totalUnread: 0, bySender: {} };
  }
});

fastify.post("/api/chat/typing", async (req, reply) => {
  try {
    const userId = await getAuthUserId(req, reply);
    const body = req.body || {};
    const type = body.type === "dm" ? "dm" : body.type === "public" ? "public" : null;
    const contextId = (body.contextId || "").toString().slice(0, 80);
    if (!type || !contextId) {
      reply.code(400);
      return { success: false, error: "Invalid typing context" };
    }
    await updateChatTyping(userId, type, contextId, !!body.isTyping);
    const user = await getUserById(userId).catch(() => null);
    const key = `${type}:${contextId}:${userId}`;
    if (body.isTyping) {
      wsTypingMap.set(key, { userId, username: user?.username || "Member", type, contextId, expiresAt: Date.now() + 4500 });
    } else {
      wsTypingMap.delete(key);
    }
    wsBroadcastTypingContext(type, contextId);
    return { success: true };
  } catch (err) {
    reply.code(authErrorStatus(err, reply, 401));
    return { success: false, error: err.message || "Sign in to update typing status" };
  }
});

fastify.get("/api/chat/typing/:type/:contextId", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    const userId = await getAuthUserId(req, reply);
    const type = req.params.type === "dm" ? "dm" : req.params.type === "public" ? "public" : null;
    if (!type) {
      reply.code(400);
      return { success: false, error: "Invalid typing context" };
    }
    const users = await getChatTyping(userId, type, req.params.contextId);
    return { success: true, users };
  } catch (err) {
    reply.code(authErrorStatus(err, reply, 401));
    return { success: false, error: err.message || "Sign in to check typing status" };
  }
});

// Community Reports Endpoint
fastify.post("/api/reports", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    const reporterId = await getAuthUserId(req, reply);
    await ensureChatTables();
    const body = req.body || {};
    const messageId = Number.parseInt(body.messageId, 10);
    const type = body.type === "dm" ? "dm" : "public";
    const reason = String(body.reason || "").trim().slice(0, 300);
    if (!Number.isInteger(messageId) || messageId < 1 || !reason) {
      reply.code(400);
      return { success: false, error: "Choose a message and provide a reason." };
    }
    let targetUserId = null;
    if (type === "public") {
      const found = await db.execute(sql`SELECT user_id FROM public_messages WHERE id = ${messageId} LIMIT 1`);
      targetUserId = found.rows?.[0]?.user_id || null;
    } else {
      const found = await db.execute(sql`SELECT sender_id FROM messages WHERE id = ${messageId} AND (sender_id = ${reporterId} OR receiver_id = ${reporterId}) LIMIT 1`);
      targetUserId = found.rows?.[0]?.sender_id || null;
    }
    if (!targetUserId) {
      reply.code(404);
      return { success: false, error: "Message not found." };
    }
    await db.execute(sql`INSERT INTO chat_reports (reporter_id,reported_user_id,message_type,message_id,reason) VALUES (${reporterId},${targetUserId},${type},${messageId},${reason})`);
    return { success: true };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message || "Could not submit report." };
  }
});

fastify.get("/api/owner/chat-reports", async (req, reply) => {
  try {
    const userId = await getAuthUserId(req, reply);
    const user = await getUserById(userId);
    if (!isUserAdmin(user)) { reply.code(403); return { success: false, error: "Owner access required." }; }
    await ensureChatTables();
    const result = await db.execute(sql`SELECT r.id,r.message_type AS "messageType",r.message_id AS "messageId",r.reason,r.details,r.status,r.created_at AS "createdAt",u.username AS "reporter",t.username AS "reportedUser" FROM chat_reports r JOIN users u ON u.id=r.reporter_id LEFT JOIN users t ON t.id=r.reported_user_id ORDER BY r.created_at DESC LIMIT 200`);
    return { success: true, reports: result.rows || [] };
  } catch (err) { reply.code(authErrorStatus(err, reply)); return { success: false, error: err.message }; }
});

// Owner Commands & System Controls (Only account with Owner role can execute)
fastify.post("/api/chat/command", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const user = await getUserById(userId);
		const isOwner = isUserAdmin(user);

		if (!isOwner) {
			reply.code(403);
			return { success: false, error: "Access Denied: Only the account with the Owner role (Alex Dalbey) can execute system commands." };
		}

		const body = req.body || {};
		const rawCmd = (body.command || "").trim();
		const channel = (body.channel || "chat-1").toString();
		const lower = rawCmd.toLowerCase();

		if (lower === "/discord") {
			// TSW Official posts: "join our discord now!"
			const botMsg = await sendOfficialBotMessage(channel, "join our discord now! https://discord.gg/Wmq7D9gh6e");
			wsBroadcastPublic(botMsg.channel || channel, {
				type: "chat:public:message",
				channel: botMsg.channel || channel,
				message: botMsg,
			});
			return {
				success: true,
				command: "/discord",
				action: "bot_message",
				message: "TSW Official posted Discord invite.",
				botMessage: botMsg
			};
		}

		if (lower === "/commands" || lower === "/comands") {
			const commandsList = [
				{ cmd: "/discord", desc: "TSW Official automatically posts 'join our discord now!' into the current channel." },
				{ cmd: "/commands (or /comands)", desc: "Lists all working commands and owner controls." },
				{ cmd: "/give role", desc: "Opens role assigner with user & role dropdowns to instantly grant roles." }
			];
			return {
				success: true,
				command: "/commands",
				action: "show_commands",
				commands: commandsList
			};
		}

		if (lower.startsWith("/give role") || lower.startsWith("/giverole")) {
			// If targetUserId & role are passed directly
			const roleParam = body.roles || body.role || body.newRole;
			if (body.targetUserId && roleParam) {
				const targetId = parseInt(body.targetUserId, 10);
				const updated = await updateUserRole(targetId, roleParam);
				const botMsg = await sendOfficialBotMessage(channel, `👑 @${updated.username} was granted roles [${updated.roles.join(', ')}] by Owner Alex Dalbey.`);
				wsBroadcastPublic(botMsg.channel || channel, {
					type: "chat:public:message",
					channel: botMsg.channel || channel,
					message: botMsg,
				});
				return {
					success: true,
					command: "/give role",
					action: "role_granted",
					targetUser: updated,
					botMessage: botMsg
				};
			}
			// Otherwise request frontend to show the role dropdown picker
			return {
				success: true,
				command: "/give role",
				action: "open_role_modal"
			};
		}

		reply.code(400);
		return {
			success: false,
			error: `Unknown command "${rawCmd}". Type /commands or /comands to list all working commands.`
		};
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Owner endpoint to get all users for the role assignment dropdown
fastify.get("/api/owner/users", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const userId = await getAuthUserId(req, reply);
		const user = await getUserById(userId);
		const isOwner = isUserAdmin(user);

		if (!isOwner) {
			reply.code(403);
			return { success: false, error: "Only the Owner can access user directory for role management." };
		}

		const usersList = await getAllUsersForOwner();
		return { success: true, users: usersList };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Owner-only moderation controls. State is stored in the existing profile preferences field.
fastify.post("/api/owner/moderate-user", async (req, reply) => {
  try {
    const ownerId = await getAuthUserId(req, reply);
    const owner = await getUserById(ownerId);
    if (!isUserAdmin(owner)) {
      reply.code(403);
      return { success: false, error: "Only the Owner can moderate users." };
    }
    const body = req.body || {};
    const targetUserId = Number.parseInt(body.targetUserId, 10);
    const action = String(body.action || "");
    if (!Number.isInteger(targetUserId) || targetUserId <= 0 || targetUserId === ownerId) {
      reply.code(400);
      return { success: false, error: "Choose a valid user to moderate." };
    }
    const target = await getUserById(targetUserId);
    if (!target) {
      reply.code(404);
      return { success: false, error: "User not found." };
    }
    let patch = {};
    if (action === "ban") {
      patch = { banned: true, banReason: String(body.reason || "No reason provided").slice(0, 240), bannedAt: new Date().toISOString() };
    } else if (action === "unban") {
      patch = { banned: false, banReason: "", bannedAt: null };
    } else if (action === "timeout") {
      const minutes = Math.max(1, Math.min(10080, Number.parseInt(body.minutes, 10) || 10));
      const until = new Date(Date.now() + minutes * 60000).toISOString();
      const scope = ["chat", "dm", "both"].includes(body.scope) ? body.scope : "both";
      if (scope === "chat" || scope === "both") patch.chatTimeoutUntil = until;
      if (scope === "dm" || scope === "both") patch.dmTimeoutUntil = until;
      patch.timeoutReason = String(body.reason || "No reason provided").slice(0, 240);
    } else if (action === "clear-timeout") {
      patch = { chatTimeoutUntil: null, dmTimeoutUntil: null, timeoutReason: "" };
    } else {
      reply.code(400);
      return { success: false, error: "Unknown moderation action." };
    }
    const moderation = await updateUserModerationState(targetUserId, patch);
    await logChatModeration(ownerId, targetUserId, action, String(body.reason || ''));
    return { success: true, target: { id: target.id, username: target.username }, moderation };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message || "Moderation action failed." };
  }
});

// Owner endpoint to assign role to a specific user
fastify.post("/api/owner/give-role", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const user = await getUserById(userId);
		const isOwner = isUserAdmin(user);

		if (!isOwner) {
			reply.code(403);
			return { success: false, error: "Only the Owner can grant roles." };
		}

		const body = req.body || {};
		const targetUserId = parseInt(body.targetUserId, 10);
		const rolesParam = body.roles || body.role || body.newRole;
		const channel = (body.channel || "chat-1").toString();

		if (isNaN(targetUserId) || !rolesParam) {
			reply.code(400);
			return { success: false, error: "targetUserId and roles are required." };
		}

		const updatedUser = await updateUserRole(targetUserId, rolesParam);
		const rolesListStr = updatedUser.roles.join(', ');
		const botMsg = await sendOfficialBotMessage(channel, `👑 @${updatedUser.username} was granted roles [${rolesListStr}] by Owner Alex Dalbey.`);
		wsBroadcastPublic(botMsg.channel || channel, {
			type: "chat:public:message",
			channel: botMsg.channel || channel,
			message: botMsg,
		});

		return {
			success: true,
			user: updatedUser,
			botMessage: botMsg,
			message: `Successfully updated @${updatedUser.username} to ${rolesListStr}`
		};
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Direct Message edit and delete
fastify.delete("/api/messages/:id", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const messageId = parseInt(req.params.id, 10);
		if (isNaN(messageId)) {
			reply.code(400);
			return { success: false, error: "Invalid message ID" };
		}
		const user = await getUserById(userId);
		const isAdmin = isUserAdmin(user);
		const result = await deleteDirectMessage(userId, messageId, isAdmin);
		if (result.senderId && result.receiverId) {
			wsSendToUsers([result.senderId, result.receiverId], {
				type: "chat:dm:delete",
				id: result.id,
				senderId: result.senderId,
				receiverId: result.receiverId,
			});
		}
		return { success: true, ...result };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

fastify.put("/api/messages/:id", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const messageId = parseInt(req.params.id, 10);
		const body = req.body || {};
		const content = (body.content || "").toString().trim();
		if (isNaN(messageId) || !content) {
			reply.code(400);
			return { success: false, error: "Invalid message ID or empty content" };
		}
		if (content.length > 4000) {
			reply.code(413);
			return { success: false, error: "Message is too long (max 4,000 characters)" };
		}
		const result = await editDirectMessage(userId, messageId, content);
		if (result.senderId && result.receiverId) {
			wsSendToUsers([result.senderId, result.receiverId], {
				type: "chat:dm:update",
				id: result.id,
				senderId: result.senderId,
				receiverId: result.receiverId,
				content: result.content,
			});
		}
		return { success: true, ...result };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Public Message edit and delete
fastify.delete("/api/public-messages/:id", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const messageId = parseInt(req.params.id, 10);
		if (isNaN(messageId)) {
			reply.code(400);
			return { success: false, error: "Invalid message ID" };
		}
		const user = await getUserById(userId);
		const isAdmin = isUserAdmin(user);
		const result = await deletePublicMessage(userId, messageId, isAdmin);
		if (result.channel) {
			wsBroadcastPublic(result.channel, {
				type: "chat:public:delete",
				id: result.id,
				channel: result.channel,
			});
		}
		return { success: true, ...result };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

fastify.put("/api/public-messages/:id", async (req, reply) => {
	try {
		const userId = await getAuthUserId(req, reply);
		const messageId = parseInt(req.params.id, 10);
		const body = req.body || {};
		const content = (body.content || "").toString().trim();
		if (isNaN(messageId) || !content) {
			reply.code(400);
			return { success: false, error: "Invalid message ID or empty content" };
		}
		if (content.length > 4000) {
			reply.code(413);
			return { success: false, error: "Message is too long (max 4,000 characters)" };
		}
		const result = await editPublicMessage(userId, messageId, content);
		if (result.channel) {
			wsBroadcastPublic(result.channel, {
				type: "chat:public:update",
				id: result.id,
				channel: result.channel,
				content: result.content,
			});
		}
		return { success: true, ...result };
	} catch (err) {
		reply.code(authErrorStatus(err, reply));
		return { success: false, error: err.message };
	}
});

// Cloud Admin & Metrics Endpoints
fastify.get("/api/admin/metrics", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) {
				currentUser = await getUserById(session.userId);
			}
		}

		const isOwner = isUserAdmin(currentUser);
		if (!isOwner) {
			reply.code(403);
			return { success: false, error: "Access denied. Only the Owner (Alex Dalbey) can access Cloud Admin." };
		}
		const dbMetrics = await getAdminMetrics();

		const uptimeSec = Math.floor(process.uptime());
		const hours = Math.floor(uptimeSec / 3600);
		const mins = Math.floor((uptimeSec % 3600) / 60);
		const secs = uptimeSec % 60;
		const uptimeStr = `${hours}h ${mins}m ${secs}s`;

		const mem = process.memoryUsage();
		const memStats = {
			rssMB: (mem.rss / 1024 / 1024).toFixed(1),
			heapUsedMB: (mem.heapUsed / 1024 / 1024).toFixed(1),
			heapTotalMB: (mem.heapTotal / 1024 / 1024).toFixed(1),
			heapPercent: Math.round((mem.heapUsed / mem.heapTotal) * 100)
		};

		return {
			success: true,
			isAdmin: isOwner,
			ownerEmail: currentUser?.email || null,
			activeUser: currentUser ? {
				id: currentUser.id,
				username: currentUser.username,
				email: currentUser.email,
				role: currentUser.role || 'owner',
				isAdmin: isUserAdmin(currentUser)
			} : null,
			system: {
				appletId: process.env.APPLET_ID || "15c18e45-b808-43b5-a99a-29ffca78b6df",
				serviceUrl: "https://ais-dev-irpbeztud5alnivyn63pfn-183866442448.us-east1.run.app",
				databaseHost: "PostgreSQL Cloud SQL Instance",
				databaseName: process.env.SQL_DB_NAME || "cloud_sql_development_database",
				region: "us-east1"
			},
			server: {
				status: "Online",
				uptime: uptimeStr,
				uptimeSeconds: uptimeSec,
				nodeVersion: process.version,
				platform: process.platform + " (" + process.arch + ")",
				memory: memStats,
				port: port
			},
			database: dbMetrics
		};
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to load cloud metrics" };
	}
});

// Database Records Inspector (Owner Only)
fastify.get("/api/admin/database-records", async (req, reply) => {
	reply.header("Cache-Control", "no-store, no-cache, must-revalidate");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) {
				currentUser = await getUserById(session.userId);
			}
		}

		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Only the Owner (Alex Dalbey) can view database records." };
		}

		const query = req.query || {};
		const table = query.table || "users";
		const search = typeof query.search === "string" ? query.search : "";
		const limit = parseInt(query.limit, 10) || 50;
		const offset = parseInt(query.offset, 10) || 0;

		const records = await getDatabaseTableRecords(table, search, limit, offset);
		return records;
	} catch (err) {
		req.log.error(err, "Failed to load database records");
		reply.code(500);
		return { success: false, error: err.message || "Failed to load database records" };
	}
});

// Owner-Only Account Browsing / Search Lookup Log
fastify.get("/api/admin/browsing-activity", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		const query = req.query || {};
		const search = typeof query.search === "string" ? query.search : "";
		const category = typeof query.category === "string" ? query.category : "all";
		const username = typeof query.username === "string" ? query.username : "";
		const day = typeof query.day === "string" ? query.day : "";
		const limit = parseInt(query.limit, 10) || 200;
		const offset = parseInt(query.offset, 10) || 0;
		const data = await getOwnerBrowsingActivity({ search, category, username, day, limit, offset });
		return {
			success: true,
			total: data.total,
			filteredTotal: data.filteredTotal,
			hasMore: data.hasMore,
			entries: data.entries,
			categoryCounts: data.categoryCounts,
			users: data.users,
			dailyStats: data.dailyStats,
			peakDay: data.peakDay,
		};
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to load browsing activity" };
	}
});

fastify.delete("/api/admin/browsing-activity", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		await clearAllBrowsingActivity();
		return { success: true };
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to clear browsing activity" };
	}
});

// VIP Access Code Verification (public or signed-in; binds user-locked codes to signed-in account)
const vipVerifyRateMap = new Map();
fastify.post("/api/vip/verify", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const ipKey = String(req.ip || "unknown");
		const now = Date.now();
		let bucket = vipVerifyRateMap.get(ipKey);
		if (!bucket || now - bucket.windowStart > 60_000) {
			bucket = { count: 0, windowStart: now };
			vipVerifyRateMap.set(ipKey, bucket);
		}
		bucket.count += 1;
		if (vipVerifyRateMap.size > 2000) {
			for (const [k, v] of vipVerifyRateMap) {
				if (now - v.windowStart > 60_000) vipVerifyRateMap.delete(k);
			}
		}
		if (bucket.count > 25) {
			reply.code(429);
			return { ok: false, reason: "rate_limited", message: "Too many attempts. Try again in a minute." };
		}

		const body = req.body || {};
		const rawCode = typeof body.code === "string" ? body.code : "";
		let currentUser = null;
		const token = extractBearerToken(req);
		if (token) {
			try {
				const session = await validateSessionToken(token);
				if (session && session.userId) {
					currentUser = await getUserById(session.userId);
				}
			} catch {}
		}

		const result = await verifyAndRedeemVipCode({ rawCode, user: currentUser });
		if (!result.ok) {
			reply.code(403);
		}
		return result;
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { ok: false, reason: "error", message: "Could not verify code right now." };
	}
});

// Owner-Only VIP Codes Management
fastify.get("/api/admin/vip-codes", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		const data = await listVipCodes();
		return { success: true, ...data };
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to load VIP codes" };
	}
});

fastify.post("/api/admin/vip-codes", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		const body = req.body || {};
		const created = await createVipCode({
			createdByUserId: currentUser?.id ?? null,
			duration: typeof body.duration === "string" ? body.duration : "7d",
			maxUses: body.maxUses != null ? Number(body.maxUses) : 1,
			lockToUser: body.lockToUser !== false,
			customCode: typeof body.customCode === "string" ? body.customCode : "",
			label: typeof body.label === "string" ? body.label : "",
		});
		return { success: true, code: created };
	} catch (err) {
		const msg = err && err.message ? err.message : "Failed to create VIP code";
		reply.code(msg.includes("duplicate") || msg.includes("unique") ? 409 : 400);
		return { success: false, error: msg.includes("unique") ? "That code already exists." : msg };
	}
});

fastify.post("/api/admin/vip-codes/default-toggle", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		const body = req.body || {};
		const enabled = await setVipDefaultCodeEnabled(body.enabled !== false);
		return { success: true, defaultCodeEnabled: enabled };
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to update default code setting" };
	}
});

fastify.patch("/api/admin/vip-codes/:id", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		const id = parseInt(req.params?.id, 10);
		if (!Number.isFinite(id) || id <= 0) {
			reply.code(400);
			return { success: false, error: "Invalid code ID" };
		}
		const body = req.body || {};
		const updated = await setVipCodeRevoked(id, !!body.revoked);
		return { success: true, ...updated };
	} catch (err) {
		reply.code(404);
		return { success: false, error: err?.message || "VIP code not found" };
	}
});

fastify.delete("/api/admin/vip-codes/:id", async (req, reply) => {
	reply.header("Cache-Control", "no-store");
	try {
		const token = extractBearerToken(req);
		let currentUser = null;
		if (token) {
			const session = await validateSessionToken(token);
			if (session && session.userId) currentUser = await getUserById(session.userId);
		}
		if (!isUserAdmin(currentUser)) {
			reply.code(403);
			return { success: false, error: "Access denied. Owner only." };
		}
		const id = parseInt(req.params?.id, 10);
		if (!Number.isFinite(id) || id <= 0) {
			reply.code(400);
			return { success: false, error: "Invalid code ID" };
		}
		await deleteVipCodeById(id);
		return { success: true, id };
	} catch (err) {
		reply.code(404);
		return { success: false, error: err?.message || "VIP code not found" };
	}
});

fastify.post("/api/admin/purge-expired", async (req, reply) => {
	try {
		const token = extractBearerToken(req);
		if (!token) {
			reply.code(401);
			return { success: false, error: "Authentication required" };
		}
		const session = await validateSessionToken(token);
		if (!session || !session.userId) {
			reply.code(401);
			return { success: false, error: "Invalid session" };
		}
		const user = await getUserById(session.userId);
		if (!isUserAdmin(user)) {
			reply.code(403);
			return { success: false, error: "Forbidden: Super Admin access required" };
		}
		const res = await purgeExpiredPublicMessages();
		return { success: true, purgedCount: res.count };
	} catch (err) {
		req.log.error(err);
		reply.code(500);
		return { success: false, error: "Failed to purge expired records" };
	}
});

fastify.get("/api/friends/mutual/:id", async (req, reply) => {
  try {
    const uid = await getAuthUserId(req, reply);
    const id = Number.parseInt(req.params.id, 10);
    if (!Number.isInteger(id) || id < 1) {
      reply.code(400);
      return { success: false, error: "Invalid user" };
    }
    return { success: true, friends: await getMutualFriends(uid, id) };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message };
  }
});

fastify.get("/api/owner/chat-logs", async (req, reply) => {
  try {
    const uid = await getAuthUserId(req, reply);
    if (!isUserAdmin(await getUserById(uid))) {
      reply.code(403);
      return { success: false, error: "Owner access required" };
    }
    return { success: true, logs: await getChatModerationLogs() };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message };
  }
});

fastify.patch("/api/owner/chat-reports/:id", async (req, reply) => {
  try {
    const uid = await getAuthUserId(req, reply);
    if (!isUserAdmin(await getUserById(uid))) {
      reply.code(403);
      return { success: false, error: "Owner access required" };
    }
    const id = Number.parseInt(req.params.id, 10);
    const status = ["open", "reviewed", "dismissed"].includes(req.body?.status) ? req.body.status : null;
    if (!id || !status) {
      reply.code(400);
      return { success: false, error: "Invalid report update" };
    }
    await setChatReportStatus(id, status);
    return { success: true };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message };
  }
});

// Owner Only: Active users list for Send User Alert
fastify.get("/api/owner/active-users", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    const uid = await getAuthUserId(req, reply);
    const user = await getUserById(uid);
    if (!isUserAdmin(user)) {
      reply.code(403);
      return { success: false, error: "Owner access required." };
    }
    const users = await getActiveUsersForOwner();
    return { success: true, users };
  } catch (err) {
    reply.code(authErrorStatus(err, reply));
    return { success: false, error: err.message };
  }
});

// Authenticated User: Cloud-Synced Workspace (Notes, Code Lab buffers, Pinned Apps)
fastify.get("/api/workspace/sync", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    const uid = await getAuthUserId(req, reply);
    const data = await getWorkspaceSync(uid);
    return { success: true, ...data };
  } catch (err) {
    reply.code(authErrorStatus(err, reply, 401));
    return { success: false, error: err.message || "Could not load synced workspace." };
  }
});

fastify.put("/api/workspace/sync", async (req, reply) => {
  reply.header("Cache-Control", "no-store");
  try {
    const uid = await getAuthUserId(req, reply);
    const rl = checkRouteRateLimit(`wsync:${uid}`, 60, 60_000);
    if (!rl.ok) {
      reply.header("Retry-After", String(rl.retryAfterSec));
      reply.code(429);
      return { success: false, error: "Saving too fast. Waiting a moment before syncing again." };
    }
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const patch: Record<string, any> = {};
    if (body.notes !== undefined) patch.notes = body.notes;
    if (body.codeBuffers !== undefined) patch.codeBuffers = body.codeBuffers;
    if (body.pinnedApps !== undefined) patch.pinnedApps = body.pinnedApps;
    const saved = await saveWorkspaceSync(uid, patch);
    const sourceClientId = String(req.headers["x-client-id"] || body.clientId || "").slice(0, 64);
    wsSendToUser(uid, {
      type: "workspace:sync",
      updatedAt: saved.updatedAt,
      sourceClientId,
    });
    return { success: true, ...saved };
  } catch (err: any) {
    const code = err?.httpStatus === 413 ? 413 : authErrorStatus(err, reply, 400);
    reply.code(code);
    return { success: false, error: err.message || "Could not save synced workspace." };
  }
});


// ===================== G@me Library (gn-math.github.io-main@1.0.5) =====================
const GNMATH_PKG_BASE = "https://cdn.jsdelivr.net/npm/gn-math.github.io-main@1.0.5";
const GNM_CATALOG_TTL_MS = 60 * 60 * 1000;
const GNM_HTML_TTL_MS = 60 * 60 * 1000;
const MAX_GNM_HTML_CACHE = 120;

let gnmCatalogCache: { expiresAt: number; payload: any } | null = null;
const gnmHtmlCache = new Map<string, { expiresAt: number; html: string }>();

const GNM_MIME_TYPES: Record<string, string> = {
	".html": "text/html; charset=utf-8",
	".htm": "text/html; charset=utf-8",
	".js": "application/javascript; charset=utf-8",
	".mjs": "application/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".wasm": "application/wasm",
	".svg": "image/svg+xml",
	".png": "image/png",
	".jpg": "image/jpeg",
	".jpeg": "image/jpeg",
	".gif": "image/gif",
	".webp": "image/webp",
	".ico": "image/x-icon",
	".mp3": "audio/mpeg",
	".ogg": "audio/ogg",
	".wav": "audio/wav",
	".m4a": "audio/mp4",
	".mp4": "video/mp4",
	".webm": "video/webm",
	".woff": "font/woff",
	".woff2": "font/woff2",
	".ttf": "font/ttf",
	".otf": "font/otf",
	".xml": "application/xml; charset=utf-8",
	".txt": "text/plain; charset=utf-8",
};

function getGnmAssetMime(filePath: string): string {
	const clean = String(filePath || "").split("?")[0].split("#")[0].toLowerCase();
	const dot = clean.lastIndexOf(".");
	if (dot !== -1) {
		const ext = clean.slice(dot);
		if (GNM_MIME_TYPES[ext]) return GNM_MIME_TYPES[ext];
	}
	return "application/octet-stream";
}

function rewriteGnmHtmlAssets(rawHtml: string): string {
	// Route jsDelivr GitHub repo URLs (which may be 403/rate-limited on /gh/) through our MIME-safe proxy
	return String(rawHtml || "").replace(
		/https:\/\/cdn\.jsdelivr\.net\/gh\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+)(?:@([A-Za-z0-9._-]+))?\//g,
		(_match, owner, repo, ref) => `/api/gnm/gh/${owner}/${repo}/${ref || "HEAD"}/`
	);
}

fastify.get("/api/gnm/catalog", async (_req, reply) => {
	reply.header("Cache-Control", "public, max-age=3600, s-maxage=21600");
	const now = Date.now();
	if (gnmCatalogCache && gnmCatalogCache.expiresAt > now) {
		return gnmCatalogCache.payload;
	}
	try {
		const res = await fetch(`${GNMATH_PKG_BASE}/zones.json`, {
			signal: AbortSignal.timeout(10000),
		});
		if (!res.ok) {
			throw new Error(`Catalog upstream HTTP ${res.status}`);
		}
		const rawList = await res.json();
		const items = Array.isArray(rawList)
			? rawList
					.filter((item) => item && typeof item.id === "number" && item.id >= 0 && typeof item.url === "string" && !item.url.startsWith("http"))
					.map((item) => {
						const file = String(item.url || "").replace("{HTML_URL}/", "").replace(/^\/+/, "");
						const coverFile = String(item.cover || "").replace("{COVER_URL}/", "").replace(/^\/+/, "");
						return {
							id: item.id,
							name: String(item.name || `G@me ${item.id}`).trim(),
							file,
							coverFile,
							author: String(item.author || "").trim(),
							authorLink: typeof item.authorLink === "string" ? item.authorLink : "",
							featured: Boolean(item.featured),
							special: Array.isArray(item.special) ? item.special.filter((s) => typeof s === "string") : [],
						};
					})
			: [];

		const payload = {
			success: true,
			version: "1.0.5",
			count: items.length,
			items,
		};
		gnmCatalogCache = {
			expiresAt: now + GNM_CATALOG_TTL_MS,
			payload,
		};
		return payload;
	} catch (err: any) {
		if (gnmCatalogCache?.payload) {
			return gnmCatalogCache.payload;
		}
		reply.code(502);
		return { success: false, error: err?.message || "Failed to load G@mes catalog", items: [] };
	}
});

async function handleServeGnmHtml(req: any, reply: any) {
	const file = String(req.params?.file || "").trim();
	if (!/^[a-zA-Z0-9._-]{1,64}\.html$/.test(file)) {
		reply.code(400);
		return reply.type("text/plain; charset=utf-8").send("Invalid G@me identifier.");
	}
	reply.header("Cache-Control", "public, max-age=3600");
	const now = Date.now();
	const cached = gnmHtmlCache.get(file);
	if (cached && cached.expiresAt > now) {
		return reply.type("text/html; charset=utf-8").send(cached.html);
	}
	try {
		const res = await fetch(`${GNMATH_PKG_BASE}/html-main/${encodeURIComponent(file)}`, {
			signal: AbortSignal.timeout(12000),
		});
		if (!res.ok) {
			reply.code(res.status === 404 ? 404 : 502);
			return reply.type("text/plain; charset=utf-8").send("G@me file unavailable.");
		}
		const rawHtml = await res.text();
		const rewritten = rewriteGnmHtmlAssets(rawHtml);
		if (gnmHtmlCache.size >= MAX_GNM_HTML_CACHE) {
			const oldestKey = gnmHtmlCache.keys().next().value;
			if (oldestKey) gnmHtmlCache.delete(oldestKey);
		}
		gnmHtmlCache.set(file, {
			expiresAt: now + GNM_HTML_TTL_MS,
			html: rewritten,
		});
		return reply.type("text/html; charset=utf-8").send(rewritten);
	} catch {
		reply.code(502);
		return reply.type("text/plain; charset=utf-8").send("Could not load G@me file.");
	}
}

fastify.get("/api/gnm/play/:file", handleServeGnmHtml);
fastify.get("/api/gnm/html/:file", handleServeGnmHtml);

const gnmAssetCache = new Map<string, { buf: Buffer; mime: string; expiresAt: number }>();
const MAX_GNM_ASSET_CACHE = 250;
const MAX_GNM_CACHED_BYTES = 512 * 1024;
const GNM_ASSET_TTL_MS = 30 * 60 * 1000;

fastify.get("/api/gnm/gh/:owner/:repo/:ref/*", async (req: any, reply: any) => {
	const owner = String(req.params?.owner || "").trim();
	const repo = String(req.params?.repo || "").trim();
	const ref = String(req.params?.ref || "HEAD").trim();
	const restRaw = String(req.params?.["*"] || "").replace(/^\/+/, "");

	if (
		!/^[A-Za-z0-9._-]{1,64}$/.test(owner) ||
		!/^[A-Za-z0-9._-]{1,100}$/.test(repo) ||
		!/^[A-Za-z0-9._-]{1,64}$/.test(ref) ||
		!restRaw
	) {
		reply.code(400);
		return reply.type("text/plain; charset=utf-8").send("Invalid G@me asset path.");
	}

	let decodedCheck = restRaw;
	try { decodedCheck = decodeURIComponent(restRaw); } catch {}
	if (decodedCheck.includes("..") || decodedCheck.includes("\\")) {
		reply.code(400);
		return reply.type("text/plain; charset=utf-8").send("Invalid path.");
	}

	const cacheKey = `${owner}/${repo}@${ref}/${restRaw}`;
	const now = Date.now();
	const cachedAsset = gnmAssetCache.get(cacheKey);
	if (cachedAsset && cachedAsset.expiresAt > now) {
		reply.header("Cache-Control", "public, max-age=86400, stale-while-revalidate=604800");
		reply.header("Cross-Origin-Resource-Policy", "cross-origin");
		reply.header("Access-Control-Allow-Origin", "*");
		return reply.type(cachedAsset.mime).send(cachedAsset.buf);
	}

	const mappedRef = ref.toLowerCase() === "latest" ? "HEAD" : ref;
	const candidates = [
		`https://raw.githubusercontent.com/${owner}/${repo}/${mappedRef}/${restRaw}`,
	];
	if (mappedRef !== "HEAD") {
		candidates.push(`https://raw.githubusercontent.com/${owner}/${repo}/HEAD/${restRaw}`);
	}
	candidates.push(`https://cdn.jsdelivr.net/gh/${owner}/${repo}@${ref}/${restRaw}`);

	for (const targetUrl of candidates) {
		try {
			const res = await fetch(targetUrl, {
				signal: AbortSignal.timeout(12000),
			});
			if (!res.ok) continue;
			const buf = Buffer.from(await res.arrayBuffer());
			const mime = getGnmAssetMime(restRaw);
			if (buf.length <= MAX_GNM_CACHED_BYTES) {
				if (gnmAssetCache.size >= MAX_GNM_ASSET_CACHE) {
					const oldestKey = gnmAssetCache.keys().next().value;
					if (oldestKey) gnmAssetCache.delete(oldestKey);
				}
				gnmAssetCache.set(cacheKey, { buf, mime, expiresAt: now + GNM_ASSET_TTL_MS });
			}
			reply.header("Cache-Control", "public, max-age=86400, stale-while-revalidate=604800");
			reply.header("Cross-Origin-Resource-Policy", "cross-origin");
			reply.header("Access-Control-Allow-Origin", "*");
			return reply.type(mime).send(buf);
		} catch {
			// try next mirror
		}
	}

	reply.code(404);
	return reply.type("text/plain; charset=utf-8").send("G@me asset not found.");
});

/* ===================== TSW Party Lobby System (Account-Only, Real-Time via /api/ws) ===================== */
const PARTY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const PARTY_MAX_MESSAGES = 60;
const PARTY_MAX_STORED_IMAGES = 18;
const PARTY_MAX_IMAGE_DATA_LEN = 2_600_000;
const PARTY_MAX_SCREEN_FRAME_LEN = 500_000;
const PARTY_SCREEN_STALE_MS = 20_000;
const PARTY_SCREEN_TAKEOVER_MS = 12_000;
const PARTY_SCREEN_MIN_INTERVAL_MS = 700;
const PARTY_IDLE_TTL_MS = 4 * 60 * 60 * 1000;

const PARTY_BLOCKED_SUBSTRINGS = [
	"nigger", "nigga", "nigg", "chink", "spic", "kike", "wetback", "beaner", "gook", "coon",
	"faggot", "fagot", "dyke", "tranny", "retard", "retarded", "raghead", "towelhead", "sandnigger",
	"porchmonkey", "zipperhead", "paki", "redskin", "cracker", "honky", "kyke", "heeb",
	"nazi", "hitler", "swastika", "kkk", "whitepower", "heilhitler",
	"cunt", "whore", "slut", "rapist", "rape", "pedophile", "pedo", "molest", "incest",
	"kys", "killurself", "killyourself", "suicide",
	"fuck", "motherfucker", "shit", "bitch", "asshole", "bastard", "dickhead", "cocksucker",
	"pussy", "blowjob", "handjob", "jizz", "cumshot", "porn", "hentai", "nsfw", "dildo"
];
const PARTY_BLOCKED_EXACT = new Set([
	"fag", "cum", "ass", "tit", "tits", "dick", "cock", "sex", "xxx", "nig", "spik", "jap", "wop", "dago", "cunt"
]);

function normalizeForPartyFilter(raw: string): string {
	return String(raw || "")
		.toLowerCase()
		.normalize("NFKD")
		.replace(/[\u0300-\u036f]/g, "")
		.replace(/[@4]/g, "a")
		.replace(/[3]/g, "e")
		.replace(/[1!|]/g, "i")
		.replace(/[0]/g, "o")
		.replace(/[5$]/g, "s")
		.replace(/[7+]/g, "t")
		.replace(/[8]/g, "b")
		.replace(/[9]/g, "g");
}

function containsBlockedPartyTerm(raw: string): boolean {
	const norm = normalizeForPartyFilter(raw);
	if (!norm.trim()) return false;

	const tokens = norm.split(/[^a-z]+/).filter(Boolean);
	for (const tok of tokens) {
		const collapsed = tok.replace(/(.)\1{2,}/g, "$1");
		const deduped = tok.replace(/(.)\1+/g, "$1");
		if (PARTY_BLOCKED_EXACT.has(tok) || PARTY_BLOCKED_EXACT.has(collapsed) || PARTY_BLOCKED_EXACT.has(deduped)) {
			return true;
		}
		for (const bad of PARTY_BLOCKED_SUBSTRINGS) {
			if (tok.includes(bad) || collapsed.includes(bad)) return true;
		}
	}

	const compact = norm.replace(/[^a-z]/g, "");
	const compactCollapsed = compact.replace(/(.)\1{2,}/g, "$1");
	for (const bad of PARTY_BLOCKED_SUBSTRINGS) {
		if (bad.length >= 4 && (compact.includes(bad) || compactCollapsed.includes(bad))) {
			return true;
		}
	}
	return false;
}

interface PartyMember {
	userId: number;
	username: string;
	displayName: string;
	avatarUrl: string;
	letterColor: string;
	role: string;
	ready: boolean;
	joinedAt: string;
}

interface PartyMessage {
	id: string;
	type: "chat" | "system";
	userId: number | null;
	username: string;
	displayName: string;
	avatarUrl: string;
	letterColor: string;
	content: string;
	imageData?: string;
	createdAt: string;
}

interface PartyScreenShare {
	sharerUserId: number;
	sharerName: string;
	frameData: string;
	updatedAt: number;
}

interface PartyLobby {
	code: string;
	name: string;
	category: string;
	visibility: "public" | "private";
	hostUserId: number;
	phase: "waiting" | "started";
	maxMembers: number;
	locked: boolean;
	members: Map<number, PartyMember>;
	messages: PartyMessage[];
	screenShare: PartyScreenShare | null;
	createdAt: string;
	updatedAt: number;
}

const partyLobbies = new Map<string, PartyLobby>();
const userPartyCode = new Map<number, string>();
const partyMsgRateMap = new Map<number, number[]>();
const partyScreenRateMap = new Map<number, number>();

function normalizePartyCode(raw: unknown): string {
	const cleaned = String(raw || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
	if (!/^[A-Z2-9]{6}$/.test(cleaned)) return "";
	return cleaned;
}

function generateUniquePartyCode(): string {
	for (let attempt = 0; attempt < 32; attempt++) {
		const bytes = crypto.randomBytes(6);
		let code = "";
		for (let i = 0; i < 6; i++) {
			code += PARTY_CODE_ALPHABET[bytes[i] % PARTY_CODE_ALPHABET.length];
		}
		if (!partyLobbies.has(code)) return code;
	}
	return crypto.randomBytes(3).toString("hex").toUpperCase();
}

function sanitizePartyText(raw: unknown, maxLen: number): string {
	return String(raw || "")
		.replace(/[\u0000-\u001F\u007F]/g, " ")
		.replace(/\s+/g, " ")
		.trim()
		.slice(0, maxLen);
}

async function resolvePartyMemberInfo(userId: number): Promise<PartyMember> {
	const user = await getUserById(userId);
	if (!user) throw new Error("Account not found.");
	let profilesList: any[] = [];
	try {
		profilesList = await getUserProfiles(userId);
	} catch {}
	const primaryProfile = profilesList && profilesList[0] ? profilesList[0] : null;
	const username = String(user.username || "Member").slice(0, 32);
	const displayName = String((primaryProfile && primaryProfile.name) || username).slice(0, 36);
	const rawPic = primaryProfile && typeof primaryProfile.profilePic === "string" ? primaryProfile.profilePic : "";
	const safeAvatar = /^(https?:\/\/|data:image\/(png|jpeg|jpg|webp|gif);base64,)/i.test(rawPic) && rawPic.length < 400000 ? rawPic : "";
	const rawColor = primaryProfile && typeof primaryProfile.letterColor === "string" ? primaryProfile.letterColor : "";
	const letterColor = /^#[0-9a-fA-F]{3,8}$/.test(rawColor) ? rawColor : "#227a52";
	return {
		userId: Number(user.id),
		username,
		displayName,
		avatarUrl: safeAvatar,
		letterColor,
		role: String(user.role || "TSW User"),
		ready: false,
		joinedAt: new Date().toISOString(),
	};
}

function appendPartySystemMessage(lobby: PartyLobby, content: string): PartyMessage {
	const msg: PartyMessage = {
		id: `sys_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
		type: "system",
		userId: null,
		username: "System",
		displayName: "System",
		avatarUrl: "",
		letterColor: "#4ade80",
		content: content.slice(0, 200),
		createdAt: new Date().toISOString(),
	};
	lobby.messages.push(msg);
	if (lobby.messages.length > PARTY_MAX_MESSAGES) {
		lobby.messages = lobby.messages.slice(-PARTY_MAX_MESSAGES);
	}
	lobby.updatedAt = Date.now();
	return msg;
}

function serializePartyLobby(lobby: PartyLobby) {
	if (lobby.screenShare && Date.now() - lobby.screenShare.updatedAt > PARTY_SCREEN_STALE_MS) {
		lobby.screenShare = null;
	}
	const membersArr = Array.from(lobby.members.values())
		.sort((a, b) => {
			if (a.userId === lobby.hostUserId) return -1;
			if (b.userId === lobby.hostUserId) return 1;
			return a.joinedAt.localeCompare(b.joinedAt);
		})
		.map((m) => ({
			...m,
			isHost: m.userId === lobby.hostUserId,
			online: Boolean(wsUserSockets.has(m.userId) && wsUserSockets.get(m.userId)!.size > 0),
		}));

	return {
		code: lobby.code,
		name: lobby.name,
		category: lobby.category,
		visibility: lobby.visibility,
		hostUserId: lobby.hostUserId,
		phase: lobby.phase,
		maxMembers: lobby.maxMembers,
		locked: lobby.locked,
		members: membersArr,
		messages: lobby.messages,
		screenShare: lobby.screenShare,
		createdAt: lobby.createdAt,
		updatedAt: lobby.updatedAt,
	};
}

function getPublicPartyDirectory() {
	const out: Array<Record<string, any>> = [];
	for (const lobby of partyLobbies.values()) {
		if (lobby.visibility !== "public" || lobby.locked || lobby.members.size === 0) continue;
		const host = lobby.members.get(lobby.hostUserId);
		out.push({
			partyId: lobby.code,
			name: lobby.name,
			category: lobby.category,
			hostName: host ? host.displayName : "Host",
			memberCount: lobby.members.size,
			maxMembers: lobby.maxMembers,
			phase: lobby.phase,
			createdAt: lobby.createdAt,
		});
	}
	out.sort((a, b) => (b.memberCount - a.memberCount) || String(b.createdAt).localeCompare(String(a.createdAt)));
	return out;
}

function broadcastPublicPartyDirectoryChanged() {
	const payload = { type: "party:public_updated" };
	for (const client of wsClients) {
		if (client.userId) wsSend(client.ws, payload);
	}
}

function broadcastPartyState(lobby: PartyLobby) {
	const ids = Array.from(lobby.members.keys());
	if (!ids.length) return;
	wsSendToUsers(ids, {
		type: "party:state",
		party: serializePartyLobby(lobby),
	});
}

function broadcastPartyPresenceForUser(userId: number) {
	const code = userPartyCode.get(Number(userId));
	if (!code) return;
	const lobby = partyLobbies.get(code);
	if (!lobby || !lobby.members.has(Number(userId))) return;
	broadcastPartyState(lobby);
}

function removeUserFromCurrentParty(userId: number, reasonText?: string) {
	const uid = Number(userId);
	const code = userPartyCode.get(uid);
	if (!code) return null;
	userPartyCode.delete(uid);
	const lobby = partyLobbies.get(code);
	if (!lobby) return null;

	const leaving = lobby.members.get(uid);
	lobby.members.delete(uid);

	if (lobby.members.size === 0) {
		partyLobbies.delete(code);
		if (lobby.visibility === "public") broadcastPublicPartyDirectoryChanged();
		return { closed: true, code };
	}

	if (lobby.screenShare && lobby.screenShare.sharerUserId === uid) {
		lobby.screenShare = null;
		wsSendToUsers(Array.from(lobby.members.keys()), {
			type: "party:screen",
			code: lobby.code,
			screenShare: null,
		});
	}

	if (leaving) {
		appendPartySystemMessage(lobby, reasonText || `${leaving.displayName} left the party.`);
	}
	if (lobby.hostUserId === uid) {
		const nextHost = Array.from(lobby.members.values()).sort((a, b) => a.joinedAt.localeCompare(b.joinedAt))[0];
		if (nextHost) {
			lobby.hostUserId = nextHost.userId;
			appendPartySystemMessage(lobby, `${nextHost.displayName} is now the host.`);
		}
	}
	lobby.updatedAt = Date.now();
	broadcastPartyState(lobby);
	if (lobby.visibility === "public") broadcastPublicPartyDirectoryChanged();
	return { closed: false, code, lobby };
}

function getUserActiveLobby(userId: number): PartyLobby | null {
	const code = userPartyCode.get(Number(userId));
	if (!code) return null;
	const lobby = partyLobbies.get(code);
	if (!lobby || !lobby.members.has(Number(userId))) {
		userPartyCode.delete(Number(userId));
		return null;
	}
	return lobby;
}

const partyScreenSweepTimer = setInterval(() => {
	const now = Date.now();
	for (const lobby of partyLobbies.values()) {
		if (lobby.screenShare && now - lobby.screenShare.updatedAt > PARTY_SCREEN_STALE_MS) {
			lobby.screenShare = null;
			wsSendToUsers(Array.from(lobby.members.keys()), {
				type: "party:screen",
				code: lobby.code,
				screenShare: null,
			});
		}
	}
}, 10_000);
if (partyScreenSweepTimer.unref) partyScreenSweepTimer.unref();

const partyCleanupTimer = setInterval(() => {
	const now = Date.now();
	for (const [code, lobby] of partyLobbies.entries()) {
		if (lobby.members.size === 0 || now - lobby.updatedAt > PARTY_IDLE_TTL_MS) {
			const ids = Array.from(lobby.members.keys());
			for (const uid of ids) {
				if (userPartyCode.get(uid) === code) userPartyCode.delete(uid);
			}
			partyLobbies.delete(code);
			if (ids.length) {
				wsSendToUsers(ids, { type: "party:closed", code, reason: "Lobby expired due to inactivity." });
			}
		}
	}
}, 5 * 60 * 1000);
if (partyCleanupTimer.unref) partyCleanupTimer.unref();

async function requirePartyAccountSession(req, reply) {
	try {
		return await getAuthSession(req, reply);
	} catch (err) {
		if (reply.statusCode === 401 || !reply.statusCode || reply.statusCode === 200) {
			reply.code(401);
			throw new Error("Sign in to a TSW account to use Party lobbies.");
		}
		throw err;
	}
}

fastify.get("/api/party/public", async (req, reply) => {
	try {
		await requirePartyAccountSession(req, reply);
		return { success: true, parties: getPublicPartyDirectory() };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 401).send({
			success: false,
			error: err?.message || "Sign in to a TSW account to browse public parties.",
		});
	}
});

fastify.get("/api/party/me", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const lobby = getUserActiveLobby(session.userId);
		return { success: true, party: lobby ? serializePartyLobby(lobby) : null };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 401).send({
			success: false,
			error: err?.message || "Sign in to a TSW account to use Party lobbies.",
		});
	}
});

fastify.post("/api/party/create", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const body = (req.body || {}) as Record<string, any>;
		const member = await resolvePartyMemberInfo(session.userId);

		const rawName = sanitizePartyText(body.name, 40);
		if (rawName && containsBlockedPartyTerm(rawName)) {
			return reply.code(400).send({ success: false, error: "That party name isn't allowed. Pick another one." });
		}
		const rawCategory = sanitizePartyText(body.category, 28) || "Hangout";
		if (containsBlockedPartyTerm(rawCategory)) {
			return reply.code(400).send({ success: false, error: "That category name isn't allowed. Pick another one." });
		}

		const visibility: "public" | "private" = String(body.visibility || "public").toLowerCase() === "private" ? "private" : "public";
		const name = rawName || `${member.displayName}'s Party`;
		const maxMembers = 12;

		removeUserFromCurrentParty(session.userId);

		const code = generateUniquePartyCode();
		const lobby: PartyLobby = {
			code,
			name,
			category: rawCategory,
			visibility,
			hostUserId: member.userId,
			phase: "waiting",
			maxMembers,
			locked: false,
			members: new Map([[member.userId, member]]),
			messages: [],
			screenShare: null,
			createdAt: new Date().toISOString(),
			updatedAt: Date.now(),
		};
		appendPartySystemMessage(
			lobby,
			visibility === "public"
				? `${member.displayName} opened a public party (${rawCategory}).`
				: `${member.displayName} created a private party. Share code ${code.slice(0, 3)}-${code.slice(3)} to invite friends.`
		);
		partyLobbies.set(code, lobby);
		userPartyCode.set(member.userId, code);

		broadcastPartyState(lobby);
		if (visibility === "public") broadcastPublicPartyDirectoryChanged();
		return { success: true, party: serializePartyLobby(lobby) };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 400).send({
			success: false,
			error: err?.message || "Could not create party.",
		});
	}
});

fastify.post("/api/party/join", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const body = (req.body || {}) as Record<string, any>;
		const viaPublicId = normalizePartyCode(body.partyId);
		const viaCode = normalizePartyCode(body.code);
		const lookupCode = viaPublicId || viaCode;
		if (!lookupCode) {
			return reply.code(400).send({ success: false, error: "Enter a valid 6-character party code." });
		}
		const lobby = partyLobbies.get(lookupCode);
		if (!lobby) {
			return reply.code(404).send({ success: false, error: "No active party found." });
		}
		if (viaPublicId && !viaCode && lobby.visibility !== "public") {
			return reply.code(403).send({ success: false, error: "This party is private. Join using its code." });
		}
		if (lobby.members.has(session.userId)) {
			return { success: true, party: serializePartyLobby(lobby) };
		}
		if (lobby.locked) {
			return reply.code(403).send({ success: false, error: "This party is locked by the host." });
		}
		if (lobby.members.size >= lobby.maxMembers) {
			return reply.code(409).send({ success: false, error: "This party is full." });
		}

		const member = await resolvePartyMemberInfo(session.userId);
		removeUserFromCurrentParty(session.userId);

		lobby.members.set(member.userId, member);
		userPartyCode.set(member.userId, lookupCode);
		appendPartySystemMessage(lobby, `${member.displayName} joined the party.`);
		broadcastPartyState(lobby);
		if (lobby.visibility === "public") broadcastPublicPartyDirectoryChanged();
		return { success: true, party: serializePartyLobby(lobby) };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 400).send({
			success: false,
			error: err?.message || "Could not join party.",
		});
	}
});

fastify.post("/api/party/leave", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		removeUserFromCurrentParty(session.userId);
		return { success: true };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 401).send({
			success: false,
			error: err?.message || "Could not leave party.",
		});
	}
});

fastify.post("/api/party/start", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const lobby = getUserActiveLobby(session.userId);
		if (!lobby) return reply.code(404).send({ success: false, error: "You are not currently in a party." });
		if (lobby.hostUserId !== session.userId) {
			return reply.code(403).send({ success: false, error: "Only the host can start the party chat." });
		}
		const body = (req.body || {}) as Record<string, any>;
		const nextPhase: "waiting" | "started" = body.phase === "waiting" ? "waiting" : "started";
		if (lobby.phase !== nextPhase) {
			lobby.phase = nextPhase;
			if (nextPhase === "waiting" && lobby.screenShare) {
				lobby.screenShare = null;
			}
			appendPartySystemMessage(
				lobby,
				nextPhase === "started"
					? "Party started — chat is open."
					: "Host returned to the waiting room."
			);
			lobby.updatedAt = Date.now();
			broadcastPartyState(lobby);
			if (lobby.visibility === "public") broadcastPublicPartyDirectoryChanged();
		}
		return { success: true, party: serializePartyLobby(lobby) };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 400).send({
			success: false,
			error: err?.message || "Could not start party.",
		});
	}
});

fastify.post("/api/party/message", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const lobby = getUserActiveLobby(session.userId);
		if (!lobby) return reply.code(404).send({ success: false, error: "Join a party before sending messages." });
		const member = lobby.members.get(session.userId);
		if (!member) return reply.code(403).send({ success: false, error: "Not a member of this party." });
		if (lobby.phase !== "started") {
			return reply.code(409).send({ success: false, error: "Waiting for the host to start the chat." });
		}

		const body = (req.body || {}) as Record<string, any>;
		const content = sanitizePartyText(body.content, 400);
		let imageData = "";
		if (typeof body.imageData === "string" && body.imageData.trim()) {
			const rawImg = body.imageData.trim();
			if (rawImg.length > PARTY_MAX_IMAGE_DATA_LEN) {
				return reply.code(400).send({ success: false, error: "Image is too large. Please pick a smaller photo." });
			}
			if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(rawImg)) {
				return reply.code(400).send({ success: false, error: "Unsupported image format. Use PNG, JPG, WebP, or GIF." });
			}
			imageData = rawImg;
		}
		if (!content && !imageData) {
			return reply.code(400).send({ success: false, error: "Enter a message or attach an image." });
		}

		const now = Date.now();
		const recent = (partyMsgRateMap.get(session.userId) || []).filter((ts) => now - ts < 10000);
		if (recent.length >= 8) {
			return reply.code(429).send({ success: false, error: "Slow down a bit before sending more messages." });
		}
		recent.push(now);
		partyMsgRateMap.set(session.userId, recent);

		const msg: PartyMessage = {
			id: `pm_${now}_${crypto.randomBytes(3).toString("hex")}`,
			type: "chat",
			userId: member.userId,
			username: member.username,
			displayName: member.displayName,
			avatarUrl: member.avatarUrl,
			letterColor: member.letterColor,
			content,
			...(imageData ? { imageData } : {}),
			createdAt: new Date(now).toISOString(),
		};
		lobby.messages.push(msg);
		if (lobby.messages.length > PARTY_MAX_MESSAGES) {
			lobby.messages = lobby.messages.slice(-PARTY_MAX_MESSAGES);
		}
		// Keep retained in-memory image messages bounded
		let imgCount = 0;
		for (let i = lobby.messages.length - 1; i >= 0; i--) {
			if (lobby.messages[i].imageData) {
				imgCount++;
				if (imgCount > PARTY_MAX_STORED_IMAGES) {
					delete lobby.messages[i].imageData;
				}
			}
		}
		lobby.updatedAt = now;

		wsSendToUsers(Array.from(lobby.members.keys()), {
			type: "party:message",
			code: lobby.code,
			message: msg,
		});
		return { success: true, message: msg };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 400).send({
			success: false,
			error: err?.message || "Could not send message.",
		});
	}
});

fastify.post("/api/party/kick", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const lobby = getUserActiveLobby(session.userId);
		if (!lobby) return reply.code(404).send({ success: false, error: "You are not currently in a party." });
		if (lobby.hostUserId !== session.userId) {
			return reply.code(403).send({ success: false, error: "Only the host can remove members." });
		}
		const targetUserId = Number((req.body as any)?.targetUserId);
		if (!Number.isInteger(targetUserId) || targetUserId <= 0 || targetUserId === session.userId) {
			return reply.code(400).send({ success: false, error: "Invalid member selected." });
		}
		const target = lobby.members.get(targetUserId);
		if (!target) return reply.code(404).send({ success: false, error: "Member is not in this party." });

		lobby.members.delete(targetUserId);
		if (userPartyCode.get(targetUserId) === lobby.code) userPartyCode.delete(targetUserId);
		if (lobby.screenShare && lobby.screenShare.sharerUserId === targetUserId) {
			lobby.screenShare = null;
			wsSendToUsers(Array.from(lobby.members.keys()), {
				type: "party:screen",
				code: lobby.code,
				screenShare: null,
			});
		}
		appendPartySystemMessage(lobby, `${target.displayName} was removed by the host.`);
		lobby.updatedAt = Date.now();

		wsSendToUser(targetUserId, {
			type: "party:kicked",
			code: lobby.code,
			reason: "You were removed from the party by the host.",
		});
		broadcastPartyState(lobby);
		if (lobby.visibility === "public") broadcastPublicPartyDirectoryChanged();
		return { success: true, party: serializePartyLobby(lobby) };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 400).send({
			success: false,
			error: err?.message || "Could not remove member.",
		});
	}
});

fastify.post("/api/party/screen", async (req, reply) => {
	try {
		const session = await requirePartyAccountSession(req, reply);
		const lobby = getUserActiveLobby(session.userId);
		if (!lobby) return reply.code(404).send({ success: false, error: "Join a party first." });
		const member = lobby.members.get(session.userId);
		if (!member) return reply.code(403).send({ success: false, error: "Not a member of this party." });
		if (lobby.phase !== "started") {
			return reply.code(409).send({ success: false, error: "Start the party chat before sharing your screen." });
		}

		const body = (req.body || {}) as Record<string, any>;
		const action = String(body.action || "frame").toLowerCase();
		const now = Date.now();

		if (action === "stop") {
			if (!lobby.screenShare) {
				return { success: true, screenShare: null };
			}
			const isSharer = lobby.screenShare.sharerUserId === session.userId;
			const isHost = lobby.hostUserId === session.userId;
			if (!isSharer && !isHost) {
				return reply.code(403).send({ success: false, error: "Only the sharer or party host can stop screen sharing." });
			}
			lobby.screenShare = null;
			lobby.updatedAt = now;
			wsSendToUsers(Array.from(lobby.members.keys()), {
				type: "party:screen",
				code: lobby.code,
				screenShare: null,
			});
			return { success: true, screenShare: null };
		}

		if (lobby.screenShare && now - lobby.screenShare.updatedAt > PARTY_SCREEN_TAKEOVER_MS) {
			lobby.screenShare = null;
		}
		if (lobby.screenShare && lobby.screenShare.sharerUserId !== session.userId) {
			return reply.code(409).send({
				success: false,
				error: `${lobby.screenShare.sharerName} is already sharing their screen.`,
			});
		}

		const lastFrameAt = partyScreenRateMap.get(session.userId) || 0;
		if (now - lastFrameAt < PARTY_SCREEN_MIN_INTERVAL_MS) {
			return { success: true, throttled: true };
		}

		const rawFrame = typeof body.frameData === "string" ? body.frameData.trim() : "";
		if (!rawFrame || rawFrame.length > PARTY_MAX_SCREEN_FRAME_LEN) {
			return reply.code(400).send({ success: false, error: "Screen frame is missing or too large." });
		}
		if (!/^data:image\/(jpeg|jpg|webp|png);base64,[A-Za-z0-9+/=]+$/i.test(rawFrame)) {
			return reply.code(400).send({ success: false, error: "Unsupported screen frame format." });
		}

		partyScreenRateMap.set(session.userId, now);
		const shareState: PartyScreenShare = {
			sharerUserId: member.userId,
			sharerName: member.displayName,
			frameData: rawFrame,
			updatedAt: now,
		};
		lobby.screenShare = shareState;
		lobby.updatedAt = now;

		const viewerIds = Array.from(lobby.members.keys()).filter((id) => id !== session.userId);
		if (viewerIds.length) {
			wsSendToUsers(viewerIds, {
				type: "party:screen",
				code: lobby.code,
				screenShare: shareState,
			});
		}
		return { success: true, updatedAt: now };
	} catch (err: any) {
		return reply.code(reply.statusCode >= 400 ? reply.statusCode : 400).send({
			success: false,
			error: err?.message || "Could not update screen share.",
		});
	}
});

fastify.setNotFoundHandler((req, reply) => {
	let pathname = "/";
	try {
		pathname = new URL(req.url || "/", "http://localhost").pathname;
	} catch {}
	if (pathname.startsWith("/api/")) {
		return reply.code(404).type("application/json; charset=utf-8").send({ success: false, error: "Endpoint not found" });
	}
	if (/\.(js|mjs|cjs)$/i.test(pathname)) {
		return reply.code(404).type("application/javascript; charset=utf-8").send("// Resource not found\n");
	}
	if (/\.(json|map)$/i.test(pathname)) {
		return reply.code(404).type("application/json; charset=utf-8").send('{"error":"Not found"}');
	}
	if (/\.(css|wasm|txt|xml|webmanifest)$/i.test(pathname)) {
		return reply.code(404).type("text/plain; charset=utf-8").send("Not found");
	}
	return reply.code(404).type("text/html; charset=utf-8").sendFile("404.html");
});

fastify.server.on("listening", () => {
	const address = fastify.server.address();
	console.log(`Scramjet proxy listening on http://0.0.0.0:${address.port}`);
	// Pre-warm core Scramjet & libcurl bundles into RAM (raw + Brotli + Gzip) for instant first load
	setTimeout(() => {
		warmProxyAssetEntry(responseEnginePath, "scramjet.js");
		warmProxyAssetEntry(responseEnginePath, "scramjet.wasm");
		warmProxyAssetEntry(responseControllerPath, "controller.api.js");
		warmProxyAssetEntry(responseControllerPath, "controller.sw.js");
		warmProxyAssetEntry(responseControllerPath, "controller.inject.js");
		warmProxyAssetEntry(responseUtilsPath, "scramjet-utils.js");
		warmProxyAssetEntry(responseLibcurlJsPath, "libcurl.mjs");
		warmProxyAssetEntry(responseLibcurlJsPath, "libcurl.wasm");
	}, 150);
	ensureUserSessionsTable().catch((err) => {
		console.warn("Could not pre-create user_sessions table:", err?.message || err);
	});
	ensureSiteSettingsTable()
		.then(() => ensureAuthSecret())
		.then(() => getAllPublicMessages().catch(() => {}))
		.catch((err) => {
			console.warn("Could not initialize site_settings / auth secret:", err?.message || err);
		});
	ensureWorkspaceSyncTable().catch((err) => {
		console.warn("Could not pre-create user_workspace_sync table:", err?.message || err);
	});
});

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

function shutdown() {
	console.log("SIGTERM signal received: closing HTTP server");
	fastify.close();
	process.exit(0);
}

let port = parseInt(process.env.PORT || "");
const portArgIdx = process.argv.indexOf("--port");
if (portArgIdx !== -1 && process.argv[portArgIdx + 1]) {
  const parsed = parseInt(process.argv[portArgIdx + 1], 10);
  if (!isNaN(parsed)) port = parsed;
}
if (isNaN(port)) port = 3000;

fastify.listen({
	port: port,
	host: "0.0.0.0",
});

