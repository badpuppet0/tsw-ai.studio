"use strict";

/*
 * TSW browser engine bridge.
 * Supports configurable transport backends (Auto, Libcurl Streaming, Libcurl Bundled, Bare HTTP Relay),
 * configurable Wisp server endpoints, URL codecs (Plain, XOR, Base64), connection pool presets, and auto-retry.
 */
(function () {
	var controller = null;
	var loadCb = null;
	var readyFailed = false;
	var keepaliveTimer = null;
	var cachedTransport = null;
	var inFlightTransport = null;
	var activeTransportLabel = "Auto";
	var libcurlGeneration = 0;

	var WORKER_SCRIPT_RE = /\/app\/worker\.js(?:\?|$)/i;
	var CLOUDRUN_WISP_URL = "wss://tsw-v2.cloud.run/app/stream/";

	var CONNECTION_PRESETS = {
		balanced: [80, 32, 6],
		high: [120, 48, 10],
		low: [32, 16, 4]
	};

	function readStoreValue(key, fallback) {
		try {
			var raw = localStorage.getItem("tsw." + key);
			if (raw === null) return fallback;
			return JSON.parse(raw);
		} catch (e) {
			return fallback;
		}
	}

	function normalizeWispUrl(raw) {
		var val = String(raw || "").trim();
		if (!val) return "";
		if (/^https?:\/\//i.test(val)) {
			val = val.replace(/^http/i, "ws");
		} else if (!/^wss?:\/\//i.test(val)) {
			val = "wss://" + val;
		}
		try {
			var parsed = new URL(val);
			if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") return "";
			if (!parsed.pathname || parsed.pathname === "/") parsed.pathname = "/wisp/";
			if (!parsed.pathname.endsWith("/")) parsed.pathname += "/";
			return parsed.href;
		} catch (e) {
			return "";
		}
	}

	function defaultBuiltinWispUrl() {
		var scheme = location.protocol === "https:" ? "wss:" : "ws:";
		return scheme + "//" + location.host + "/app/stream/";
	}

	function readProxyConfig() {
		var transport = readStoreValue("proxyTransport", "auto");
		if (["auto", "libcurl-stream", "libcurl-bundled", "bare"].indexOf(transport) < 0) {
			transport = "auto";
		}
		var wispMode = readStoreValue("proxyWispMode", "builtin");
		if (["builtin", "cloudrun", "custom"].indexOf(wispMode) < 0) {
			wispMode = "builtin";
		}
		var wispCustom = normalizeWispUrl(readStoreValue("proxyWispCustom", ""));
		var codec = readStoreValue("proxyCodec", "plain");
		if (["plain", "xor", "base64"].indexOf(codec) < 0) {
			codec = "plain";
		}
		var connPreset = readStoreValue("proxyConnections", "balanced");
		if (!CONNECTION_PRESETS[connPreset]) {
			connPreset = "balanced";
		}
		var autoRetry = readStoreValue("proxyAutoRetry", true);
		autoRetry = autoRetry !== false;

		var wispUrl = defaultBuiltinWispUrl();
		if (wispMode === "cloudrun") {
			wispUrl = CLOUDRUN_WISP_URL;
		} else if (wispMode === "custom" && wispCustom) {
			wispUrl = wispCustom;
		}

		return {
			transport: transport,
			wispMode: wispMode,
			wispCustom: wispCustom,
			wispUrl: wispUrl,
			codec: codec,
			connectionsKey: connPreset,
			connections: CONNECTION_PRESETS[connPreset].slice(),
			autoRetry: autoRetry
		};
	}

	function buildCodec(name) {
		if (name === "xor") {
			return {
				encode: function (e) {
					if (!e) return e;
					var b = new TextEncoder().encode(String(e));
					var k = [91, 47, 118, 23, 165, 78, 211, 54];
					var out = "";
					for (var i = 0; i < b.length; i++) {
						out += String.fromCharCode((b[i] ^ k[i & 7] ^ ((i * 13) & 255)) & 255);
					}
					return btoa(out).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
				},
				decode: function (e) {
					if (!e) return e;
					try {
						var s = String(e).replace(/-/g, "+").replace(/_/g, "/");
						while (s.length & 3) s += "=";
						var raw = atob(s);
						var k = [91, 47, 118, 23, 165, 78, 211, 54];
						var b = new Uint8Array(raw.length);
						for (var i = 0; i < raw.length; i++) {
							b[i] = (raw.charCodeAt(i) ^ k[i & 7] ^ ((i * 13) & 255)) & 255;
						}
						return new TextDecoder().decode(b);
					} catch (err) {
						try { return decodeURIComponent(e); } catch (err2) { return e; }
					}
				}
			};
		}
		if (name === "base64") {
			return {
				encode: function (e) {
					if (!e) return e;
					var b = new TextEncoder().encode(String(e));
					var out = "";
					for (var i = 0; i < b.length; i++) {
						out += String.fromCharCode(b[i]);
					}
					return btoa(out).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
				},
				decode: function (e) {
					if (!e) return e;
					try {
						var s = String(e).replace(/-/g, "+").replace(/_/g, "/");
						while (s.length & 3) s += "=";
						var raw = atob(s);
						var b = new Uint8Array(raw.length);
						for (var i = 0; i < raw.length; i++) {
							b[i] = raw.charCodeAt(i);
						}
						return new TextDecoder().decode(b);
					} catch (err) {
						try { return decodeURIComponent(e); } catch (err2) { return e; }
					}
				}
			};
		}
		return {
			encode: function (e) { return e ? encodeURIComponent(e) : e; },
			decode: function (e) { return e ? decodeURIComponent(e) : e; }
		};
	}

	function preloadAsset(href, asType, useCrossOrigin) {
		try {
			if (!document.head || document.head.querySelector('link[href="' + href + '"]')) return;
			var link = document.createElement("link");
			link.rel = "preload";
			link.as = asType;
			link.href = href;
			if (useCrossOrigin) link.crossOrigin = "anonymous";
			document.head.appendChild(link);
		} catch (e) {}
	}

	function loadScript(src) {
		return new Promise(function (resolve, reject) {
			var script = document.createElement("script");
			script.src = src;
			script.async = false;
			script.onload = resolve;
			script.onerror = function () {
				reject(new Error("Failed to load " + src));
			};
			document.head.appendChild(script);
		});
	}

	function emitEngineState(ok, err) {
		try {
			window.dispatchEvent(new CustomEvent("tsw-engine-state", {
				detail: {
					ok: ok,
					error: err || null,
					transport: activeTransportLabel
				}
			}));
		} catch (e) {}
	}

	function withTimeout(promise, ms, label) {
		return new Promise(function (resolve, reject) {
			var done = false;
			var timer = setTimeout(function () {
				if (done) return;
				done = true;
				reject(new Error(label || "Proxy initialization timed out."));
			}, ms);
			Promise.resolve(promise).then(function (val) {
				if (done) return;
				done = true;
				clearTimeout(timer);
				resolve(val);
			}, function (err) {
				if (done) return;
				done = true;
				clearTimeout(timer);
				reject(err);
			});
		});
	}

	function waitForState(worker, msTimeout) {
		if (!worker || worker.state === "activated" || worker.state === "redundant") {
			return Promise.resolve();
		}
		return new Promise(function (resolve) {
			var timeout = setTimeout(done, msTimeout || 8000);
			function done() {
				clearTimeout(timeout);
				worker.removeEventListener("statechange", onChange);
				resolve();
			}
			function onChange() {
				if (worker.state === "activated" || worker.state === "redundant") {
					done();
				}
			}
			worker.addEventListener("statechange", onChange);
		});
	}

	function isCurrentWorker(worker) {
		return !!(worker && WORKER_SCRIPT_RE.test(worker.scriptURL || ""));
	}

	function waitForController(registration, targetWorker, msTimeout) {
		var desired = targetWorker || registration.active;
		var currentCtrl = navigator.serviceWorker.controller;
		if (
			currentCtrl &&
			(currentCtrl === desired || (currentCtrl.state === "activated" && isCurrentWorker(currentCtrl)))
		) {
			return Promise.resolve(currentCtrl);
		}
		function requestClaim() {
			try {
				var target = (registration && registration.active && isCurrentWorker(registration.active)) ? registration.active : desired;
				if (target && typeof target.postMessage === "function") {
					target.postMessage({ $tsw$claim: true });
				}
			} catch (e) {}
		}
		requestClaim();
		return new Promise(function (resolve, reject) {
			var claimRetry = setTimeout(requestClaim, 550);
			var timeout = setTimeout(function () {
				clearTimeout(claimRetry);
				navigator.serviceWorker.removeEventListener("controllerchange", changed);
				var current = navigator.serviceWorker.controller;
				if (current && current.state === "activated" && isCurrentWorker(current)) {
					resolve(current);
					return;
				}
				reject(new Error("Service worker is not controlling this tab yet. Reload the page normally to activate the proxy."));
			}, msTimeout || 8000);
			function changed() {
				var active = navigator.serviceWorker.controller;
				var target = registration.active || desired;
				if (active && (active === target || active === desired || isCurrentWorker(active))) {
					clearTimeout(claimRetry);
					clearTimeout(timeout);
					navigator.serviceWorker.removeEventListener("controllerchange", changed);
					resolve(active);
				}
			}
			navigator.serviceWorker.addEventListener("controllerchange", changed);
		});
	}

	async function cleanupStaleServiceWorkers() {
		if (!navigator.serviceWorker || typeof navigator.serviceWorker.getRegistrations !== "function") return;
		try {
			var regs = await navigator.serviceWorker.getRegistrations();
			for (var i = 0; i < regs.length; i++) {
				var reg = regs[i];
				var w = reg.active || reg.waiting || reg.installing;
				if (w && !isCurrentWorker(w)) {
					try { await reg.unregister(); } catch (e) {}
				}
			}
		} catch (e) {}
	}

	async function resolveActivatedWorker(registration) {
		var currentCtrl = navigator.serviceWorker.controller;
		if (
			currentCtrl &&
			currentCtrl.state === "activated" &&
			registration.active === currentCtrl &&
			!registration.waiting &&
			!registration.installing &&
			isCurrentWorker(currentCtrl)
		) {
			return currentCtrl;
		}
		for (var attempt = 0; attempt < 3; attempt++) {
			if (registration.waiting) {
				try { registration.waiting.postMessage({ $tsw$skipWaiting: true }); } catch (e) {}
				await waitForState(registration.waiting, 8000);
			}
			if (registration.installing) {
				await waitForState(registration.installing, 8000);
			}
			if (registration.waiting && registration.waiting.state !== "activated") {
				try { registration.waiting.postMessage({ $tsw$skipWaiting: true }); } catch (e) {}
				await waitForState(registration.waiting, 8000);
			}
			if (registration.active && registration.active.state !== "activated" && registration.active.state !== "redundant") {
				await waitForState(registration.active, 8000);
			}
			var readyReg = await Promise.race([
				navigator.serviceWorker.ready,
				new Promise(function (resolve) { setTimeout(function () { resolve(null); }, 3000); })
			]);
			var candidate =
				(registration.active && registration.active.state === "activated" && isCurrentWorker(registration.active) && registration.active) ||
				(readyReg && readyReg.active && readyReg.active.state === "activated" && isCurrentWorker(readyReg.active) && readyReg.active) ||
				(navigator.serviceWorker.controller &&
					navigator.serviceWorker.controller.state === "activated" &&
					isCurrentWorker(navigator.serviceWorker.controller) &&
					navigator.serviceWorker.controller);
			if (candidate) return candidate;
			if (navigator.serviceWorker.getRegistration) {
				var latest = await navigator.serviceWorker.getRegistration("/");
				if (latest) registration = latest;
			}
			await new Promise(function (resolve) { setTimeout(resolve, 250); });
		}
		return null;
	}

	async function registerServiceWorker() {
		if (typeof window.registerSW === "function") {
			return window.registerSW();
		}
		if (!navigator.serviceWorker) {
			if (
				location.protocol !== "https:" &&
				location.hostname !== "localhost" &&
				location.hostname !== "127.0.0.1"
			) {
				throw new Error("Service workers cannot be registered without https.");
			}
			throw new Error("Your browser doesn't support service workers.");
		}
		var fallbackRegister = function () {
			return navigator.serviceWorker.register("/app/worker.js", { scope: "/", updateViaCache: "imports" });
		};
		window.registerSW = fallbackRegister;
		return fallbackRegister();
	}

	async function ensureServiceWorkerReady(isRetry) {
		await cleanupStaleServiceWorkers();
		var registration = await withTimeout(registerServiceWorker(), 10000, "Service worker registration timed out.");
		var serviceworker = await resolveActivatedWorker(registration);
		if (!serviceworker) {
			if (isRetry && registration && typeof registration.update === "function") {
				try { await withTimeout(registration.update(), 5000, "Service worker update timed out."); } catch (e) {}
			} else {
				await cleanupStaleServiceWorkers();
				registration = await withTimeout(registerServiceWorker(), 10000, "Service worker registration timed out.");
			}
			serviceworker = await resolveActivatedWorker(registration);
		}
		if (!serviceworker || serviceworker.state !== "activated" || !isCurrentWorker(serviceworker)) {
			throw new Error("Service worker did not activate.");
		}
		if (navigator.serviceWorker.controller !== serviceworker) {
			var alreadyActivated = !registration.installing && !registration.waiting && serviceworker.state === "activated";
			serviceworker = await waitForController(registration, serviceworker, alreadyActivated ? 5000 : 10000);
		}
		return serviceworker;
	}

	async function loadCoreScripts() {
		preloadAsset("/lib/core/scramjet.wasm", "fetch", true);

		var pending = [];
		if (!window.$scramjet) pending.push(loadScript("/lib/core/scramjet.js"));
		if (!window.$scramjetController) pending.push(loadScript("/files/ctrl/controller.api.js"));
		if (!window.$scramjetUtils) pending.push(loadScript("/files/utils/scramjet-utils.js"));
		if (pending.length) {
			await Promise.all(pending);
		}
	}

	function headersToObject(headers) {
		var headersObj = {};
		if (!headers) return headersObj;
		if (typeof headers[Symbol.iterator] === "function") {
			for (var pair of headers) {
				if (pair && pair.length >= 2) {
					headersObj[pair[0]] = pair[1];
				}
			}
		} else if (typeof headers === "object") {
			Object.keys(headers).forEach(function (k) {
				headersObj[k] = headers[k];
			});
		}
		return headersObj;
	}

	function headersToPairs(headers) {
		var pairs = [];
		if (!headers) return pairs;
		if (typeof headers[Symbol.iterator] === "function") {
			for (var pair of headers) {
				if (pair && pair.length >= 2) {
					pairs.push([String(pair[0]), String(pair[1])]);
				}
			}
		} else if (typeof headers === "object") {
			Object.keys(headers).forEach(function (k) {
				if (headers[k] != null) pairs.push([k, String(headers[k])]);
			});
		}
		return pairs;
	}

	var wasmGloballyBroken = false;

	function isWasmFatalError(err) {
		if (!err) return false;
		if (typeof WebAssembly !== "undefined" && typeof WebAssembly.RuntimeError === "function" && err instanceof WebAssembly.RuntimeError) {
			return true;
		}
		var name = String((err && err.name) || "");
		var msg = String((err && err.message) || err || "");
		if (name === "RuntimeError") return true;
		return /(memory access out of bounds|unreachable|table index is out of bounds|null function|function signature mismatch|wasm-function|libcurl\.wasm|out of memory)/i.test(msg);
	}

	function stopSessionLoop(sess) {
		if (!sess) return;
		if (sess.event_loop != null) {
			try { clearInterval(sess.event_loop); } catch (e) {}
			sess.event_loop = null;
		}
	}

	function patchLibcurlSessionProto(SessionCtor, onWasmCrash) {
		if (typeof SessionCtor !== "function" || !SessionCtor.prototype) return;
		var httpProto = SessionCtor.prototype;
		var baseProto = Object.getPrototypeOf(httpProto);
		var targetProto =
			baseProto && baseProto !== Object.prototype && typeof baseProto.event_loop_func === "function"
				? baseProto
				: httpProto;

		if (!targetProto.__tswCrashHandlers) {
			targetProto.__tswCrashHandlers = [];
		}
		if (typeof onWasmCrash === "function" && targetProto.__tswCrashHandlers.indexOf(onWasmCrash) === -1) {
			targetProto.__tswCrashHandlers.push(onWasmCrash);
		}

		if (targetProto.__tswWasmPatched) return;
		targetProto.__tswWasmPatched = true;

		function handleSessionCrash(sess, err) {
			stopSessionLoop(sess);
			wasmGloballyBroken = true;
			if (sess) {
				sess.__tswWasmBroken = true;
				sess.session_ptr = null;
				sess.active_requests = 0;
				if (Array.isArray(sess.requests_list)) sess.requests_list.length = 0;
			}
			console.warn("[TSW] Libcurl WASM error detected; switching to server HTTP relay:", err && err.message ? err.message : err);
			var handlers = targetProto.__tswCrashHandlers ? targetProto.__tswCrashHandlers.slice() : [];
			for (var i = 0; i < handlers.length; i++) {
				try { handlers[i](err); } catch (e) {}
			}
		}

		if (typeof targetProto.event_loop_func === "function") {
			var origEventLoopFunc = targetProto.event_loop_func;
			targetProto.event_loop_func = function () {
				if (wasmGloballyBroken || this.__tswWasmBroken || !this.session_ptr) {
					stopSessionLoop(this);
					return;
				}
				try {
					return origEventLoopFunc.call(this);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
						return;
					}
					stopSessionLoop(this);
					console.warn("[TSW] Libcurl event loop error:", err && err.message ? err.message : err);
				}
			};
		}

		if (typeof targetProto.remove_request_now === "function") {
			var origRemoveRequestNow = targetProto.remove_request_now;
			targetProto.remove_request_now = function (request_ptr) {
				if (!request_ptr || wasmGloballyBroken || this.__tswWasmBroken) return;
				// Note: WASM malloc reuses request_ptr addresses across requests, so never
				// blacklist numeric pointers permanently; requests_list is the exact active set.
				if (Array.isArray(this.requests_list) && this.requests_list.indexOf(request_ptr) === -1) {
					return;
				}
				try {
					return origRemoveRequestNow.call(this, request_ptr);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
						return;
					}
				}
			};
		}

		if (typeof targetProto.remove_request === "function") {
			var origRemoveRequest = targetProto.remove_request;
			targetProto.remove_request = function (request_ptr) {
				if (!request_ptr || wasmGloballyBroken || this.__tswWasmBroken || !this.session_ptr) return;
				try {
					return origRemoveRequest.call(this, request_ptr);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
					}
				}
			};
		}

		if (typeof targetProto.start_request === "function") {
			var origStartRequest = targetProto.start_request;
			targetProto.start_request = function (request_ptr) {
				if (wasmGloballyBroken || this.__tswWasmBroken || !this.session_ptr) {
					throw new Error("Libcurl WASM session is unavailable.");
				}
				try {
					return origStartRequest.call(this, request_ptr);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
					}
					throw err;
				}
			};
		}

		if (typeof targetProto.close_now === "function") {
			var origCloseNow = targetProto.close_now;
			targetProto.close_now = function () {
				stopSessionLoop(this);
				if (wasmGloballyBroken || this.__tswWasmBroken || !this.session_ptr) {
					this.session_ptr = null;
					if (Array.isArray(this.requests_list)) this.requests_list.length = 0;
					return;
				}
				try {
					if (Array.isArray(this.requests_list) && this.requests_list.length) {
						var snapshot = this.requests_list.slice();
						for (var i = 0; i < snapshot.length; i++) {
							if (typeof this.remove_request_now === "function") {
								this.remove_request_now(snapshot[i]);
							}
						}
					}
					return origCloseNow.call(this);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
						return;
					}
				} finally {
					stopSessionLoop(this);
					this.session_ptr = null;
				}
			};
		}

		if (typeof httpProto.close === "function" && !httpProto.__tswClosePatched) {
			httpProto.__tswClosePatched = true;
			var origHttpClose = httpProto.close;
			httpProto.close = function () {
				stopSessionLoop(this);
				if (wasmGloballyBroken || this.__tswWasmBroken || !this.session_ptr) {
					this.session_ptr = null;
					return;
				}
				try {
					return origHttpClose.call(this);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
					}
				}
			};
		} else if (typeof targetProto.close === "function" && !targetProto.__tswClosePatched) {
			targetProto.__tswClosePatched = true;
			var origBaseClose = targetProto.close;
			targetProto.close = function () {
				stopSessionLoop(this);
				if (wasmGloballyBroken || this.__tswWasmBroken || !this.session_ptr) {
					this.session_ptr = null;
					return;
				}
				try {
					return origBaseClose.call(this);
				} catch (err) {
					if (isWasmFatalError(err)) {
						handleSessionCrash(this, err);
					}
				}
			};
		}
	}

	function attachTransientRetry(transport, proxyCfg) {
		if (!transport || transport.__tswRetryWrapped || typeof transport.request !== "function") {
			return attachAdultNetworkGuard(transport);
		}
		if (proxyCfg && proxyCfg.autoRetry === false) {
			return attachAdultNetworkGuard(transport);
		}
		transport.__tswRetryWrapped = true;
		var connLimits = (proxyCfg && proxyCfg.connections) || [80, 32, 6];
		var origTransportRequest = transport.request.bind(transport);
		var resetSessionPromise = null;
		var bareFallbackTransport = null;
		var bareFallbackPromise = null;

		var activateBareFallback = function () {
			if (bareFallbackTransport) return Promise.resolve(bareFallbackTransport);
			if (bareFallbackPromise) return bareFallbackPromise;
			var wispUrl = transport.wisp || (proxyCfg && proxyCfg.wispUrl) || defaultWispUrl();
			bareFallbackPromise = initBareTransport(wispUrl, proxyCfg)
				.then(function (bare) {
					bareFallbackTransport = bare;
					cachedTransport = bare;
					return bare;
				})
				.catch(function (err) {
					bareFallbackPromise = null;
					throw err;
				});
			return bareFallbackPromise;
		};

		if (transport.session && typeof transport.session.constructor === "function") {
			patchLibcurlSessionProto(transport.session.constructor, function () {
				activateBareFallback().catch(function () {});
			});
		}

		var scheduleSafeClose = function (prevSession, triesLeft) {
			setTimeout(function () {
				try {
					if (!prevSession || wasmGloballyBroken || prevSession.__tswWasmBroken || !prevSession.session_ptr) {
						stopSessionLoop(prevSession);
						return;
					}
					var stillBusy =
						(prevSession.active_requests && prevSession.active_requests > 0) ||
						(Array.isArray(prevSession.requests_list) && prevSession.requests_list.length > 0);
					if (stillBusy && triesLeft > 0) {
						scheduleSafeClose(prevSession, triesLeft - 1);
						return;
					}
					if (!stillBusy && typeof prevSession.close === "function") {
						stopSessionLoop(prevSession);
						prevSession.close();
					}
				} catch (e) {}
			}, 8000);
		};

		var resetLibcurlSession = function () {
			if (wasmGloballyBroken || (transport.session && transport.session.__tswWasmBroken)) {
				return activateBareFallback().catch(function () {});
			}
			if (resetSessionPromise) return resetSessionPromise;
			resetSessionPromise = Promise.resolve().then(function () {
				if (wasmGloballyBroken) return;
				if (transport.session && typeof transport.session.constructor === "function") {
					var prevSession = transport.session;
					var SessionCtor = prevSession.constructor;
					patchLibcurlSessionProto(SessionCtor, function () {
						activateBareFallback().catch(function () {});
					});
					var freshSession = new SessionCtor({ proxy: transport.proxy });
					if (typeof freshSession.set_connections === "function") {
						freshSession.set_connections(connLimits[0], connLimits[1], connLimits[2]);
					}
					transport.session = freshSession;
					scheduleSafeClose(prevSession, 3);
				}
			}).catch(function (err) {
				if (isWasmFatalError(err)) {
					wasmGloballyBroken = true;
					return activateBareFallback().catch(function () {});
				}
			}).finally(function () {
				setTimeout(function () {
					resetSessionPromise = null;
				}, 250);
			});
			return resetSessionPromise;
		};

		var callBareRequest = async function (targetRemote, method, body, headers, signal) {
			var bare = await activateBareFallback();
			var fn = bare.__tswRawRequest || bare.request.bind(bare);
			return await fn(targetRemote, method, body, headers, signal);
		};

		transport.request = async function (remote, method, body, headers, signal) {
			var replayableBody =
				body == null ||
				typeof body === "string" ||
				body instanceof ArrayBuffer ||
				ArrayBuffer.isView(body);
			var maxAttempts = replayableBody ? 2 : 1;
			var lastErr;
			var targetRemote = remote;
			var triedHttpsUpgrade = false;
			var upperMethod = String(method || "GET").toUpperCase();
			var canUpgradeHttp =
				(upperMethod === "GET" || upperMethod === "HEAD") &&
				targetRemote &&
				targetRemote.protocol === "http:" &&
				!/^(localhost|127\.0\.0\.1|\[::1\])$/i.test(targetRemote.hostname || "");
			var reqTimeoutMs = (upperMethod === "GET" || upperMethod === "HEAD") ? 12000 : 18000;

			if (bareFallbackTransport || wasmGloballyBroken || (transport.session && transport.session.__tswWasmBroken)) {
				return await callBareRequest(targetRemote, method, body, headers, signal);
			}

			for (var attempt = 1; attempt <= maxAttempts; attempt++) {
				try {
					return await withTimeout(
						origTransportRequest(targetRemote, method, body, headers, signal),
						reqTimeoutMs,
						"Upstream proxy request timed out."
					);
				} catch (err) {
					lastErr = err;
					if (signal && signal.aborted) {
						throw err;
					}
					if (isWasmFatalError(err) || wasmGloballyBroken || (transport.session && transport.session.__tswWasmBroken)) {
						wasmGloballyBroken = true;
						if (transport.session) {
							stopSessionLoop(transport.session);
							transport.session.__tswWasmBroken = true;
						}
						return await callBareRequest(targetRemote, method, body, headers, signal);
					}
					var msg = String((err && err.message) || err || "");
					var isTimedOut = /timed out/i.test(msg);
					var isTransient = isTimedOut || /\berror code (?:7|28|35|52|55|56)\b/i.test(msg);
					if (!isTransient) {
						throw err;
					}
					if (canUpgradeHttp && !triedHttpsUpgrade && attempt >= 2) {
						triedHttpsUpgrade = true;
						try {
							targetRemote = new URL(targetRemote.href.replace(/^http:/i, "https:"));
						} catch (e) {}
					}
					if (isTimedOut && replayableBody) {
						try {
							return await callBareRequest(targetRemote, method, body, headers, signal);
						} catch (bareErr) {
							lastErr = bareErr;
						}
					}
					if (attempt >= maxAttempts) {
						if (replayableBody) {
							try {
								return await callBareRequest(targetRemote, method, body, headers, signal);
							} catch (bareErr2) {
								throw bareErr2;
							}
						}
						throw lastErr;
					}
					await resetLibcurlSession();
					if (bareFallbackTransport || wasmGloballyBroken) {
						return await callBareRequest(targetRemote, method, body, headers, signal);
					}
					await new Promise(function (resolve) {
						setTimeout(resolve, 120 * attempt);
					});
				}
			}
			throw lastErr;
		};
		return attachAdultNetworkGuard(transport);
	}

	function getHeaderCI(headers, name) {
		if (!headers || !name) return "";
		var target = String(name).toLowerCase();
		if (typeof headers.get === "function") {
			try {
				var v = headers.get(name);
				if (v != null) return String(v);
			} catch (e) {}
		}
		if (Array.isArray(headers)) {
			for (var i = 0; i < headers.length; i++) {
				var pair = headers[i];
				if (pair && pair.length >= 2 && String(pair[0]).toLowerCase() === target) {
					return String(pair[1] == null ? "" : pair[1]);
				}
			}
			return "";
		}
		if (typeof headers === "object") {
			var keys = Object.keys(headers);
			for (var j = 0; j < keys.length; j++) {
				if (keys[j].toLowerCase() === target) {
					return String(headers[keys[j]] == null ? "" : headers[keys[j]]);
				}
			}
		}
		return "";
	}

	/* ===================== Built-In Ad, Tracker & Popup Blocker ===================== */
	var AD_BLOCK_STORAGE_KEY = "tsw.adBlock";
	var AD_BLOCK_COUNT_KEY = "tsw.adBlockCount";
	var adBlockBlockedCount = 0;
	try {
		adBlockBlockedCount = Math.max(0, parseInt(localStorage.getItem(AD_BLOCK_COUNT_KEY) || "0", 10) || 0);
	} catch (e) {}

	var AD_BLOCK_EXACT_OR_SUFFIX_HOSTS = [
		"doubleclick.net", "googlesyndication.com", "googleadservices.com", "googletagservices.com",
		"googletagmanager.com", "google-analytics.com", "adservice.google.com", "pagead2.googlesyndication.com",
		"tpc.googlesyndication.com", "imasdk.googleapis.com", "adnxs.com", "adsrvr.org", "adform.net",
		"advertising.com", "adroll.com", "adsterra.com", "highperformanceformat.com", "effectivegatecpm.com",
		"profitablegatecpm.com", "popads.net", "popcash.net", "propellerads.com", "propu.sh",
		"monetag.com", "alwingulla.com", "onclkds.com", "clickadu.com", "hilltopads.net",
		"hilltopads.com", "adcash.com", "acscdn.com", "taboola.com", "outbrain.com",
		"mgid.com", "revcontent.com", "criteo.com", "criteo.net", "pubmatic.com",
		"rubiconproject.com", "openx.net", "casalemedia.com", "indexww.com", "3lift.com",
		"sharethrough.com", "smartadserver.com", "yieldmo.com", "sovrn.com", "lijit.com",
		"amazon-adsystem.com", "moatads.com", "doubleverify.com", "adsafeprotected.com", "scorecardresearch.com",
		"quantserve.com", "hotjar.com", "fullstory.com", "mouseflow.com", "crazyegg.com",
		"clarity.ms", "omtrdc.net", "demdex.net", "krxd.net", "bluekai.com",
		"rlcdn.com", "tapad.com", "bidswitch.net", "casalemedia.com", "contextweb.com",
		"medianet.com", "media.net", "bidvertiser.com", "infolinks.com", "chitika.net",
		"exoclick.com", "exosrv.com", "realsrv.com", "trafficjunky.net", "juicyads.com",
		"trafficstars.com", "tsyndicate.com", "plugrush.com", "ero-advertising.com", "adspyglass.com",
		"adskeeper.com", "adblade.com", "adcolony.com", "applovin.com", "unityads.unity3d.com",
		"chartboost.com", "vungle.com", "ironsrc.com", "supersonicads.com", "tapjoy.com",
		"flurry.com", "branch.io", "appsflyer.com", "adjust.com", "kochava.com",
		"mixpanel.com", "amplitude.com", "segment.io", "segment.com", "heapanalytics.com",
		"newrelic.com", "nr-data.net", "bugsnag.com", "sentry-cdn.com", "mc.yandex.ru",
		"an.yandex.ru", "ads.yahoo.com", "ads.twitter.com", "analytics.twitter.com", "ads.pinterest.com",
		"ads.tiktok.com", "analytics.tiktok.com", "ads.reddit.com", "alb.reddit.com", "events.redditmedia.com",
		"tr.snapchat.com", "sc-static.net", "connect.facebook.net", "pixel.facebook.com", "an.facebook.com",
		"bat.bing.com", "ads.linkedin.com", "px.ads.linkedin.com", "snap.licdn.com", "cdn.taboola.com",
		"widgets.outbrain.com", "zergnet.com", "nativo.com", "teads.tv", "spotxchange.com",
		"springserve.com", "connatix.com", "jwpltx.com", "innovid.com", "flashtalking.com",
		"serving-sys.com", "sizmek.com", "eyeota.net", "exelator.com", "lotame.com",
		"crwdcntrl.net", "agkn.com", "pippio.com", "id5-sync.com", "liadm.com",
		"intentiq.com", "adition.com", "admantx.com", "admixer.net", "adnxs-simple.com",
		"adrecover.com", "adthrive.com", "mediavine.com", "ezoic.net", "ezojs.com",
		"freestar.com", "snigelweb.com", "nitropay.com", "playwire.com", "intergient.com",
		"venatusmedia.com", "fuseplatform.net", "pub.network", "vdo.ai", "aniview.com",
		"primis.tech", "anyclip.com", "kargo.com", "gumgum.com", "seedtag.com",
		"triplelift.com", "undertone.com", "vibrantmedia.com", "zemanta.com", "zeroredirect1.com",
		"adclick.g.doubleclick.net", "securepubads.g.doubleclick.net", "fundingchoicesmessages.google.com"
	];

	var POPUP_NAV_BLOCK_HOSTS = [
		"popads.net", "popcash.net", "propellerads.com", "propu.sh", "monetag.com",
		"alwingulla.com", "onclkds.com", "clickadu.com", "hilltopads.net", "hilltopads.com",
		"adcash.com", "acscdn.com", "adsterra.com", "highperformanceformat.com", "effectivegatecpm.com",
		"profitablegatecpm.com", "doubleclick.net", "googleadservices.com", "exoclick.com", "exosrv.com",
		"trafficjunky.net", "juicyads.com", "trafficstars.com", "tsyndicate.com", "plugrush.com",
		"adspyglass.com", "zeroredirect1.com"
	];

	var AD_BLOCK_HOST_SET = Object.create(null);
	for (var ah = 0; ah < AD_BLOCK_EXACT_OR_SUFFIX_HOSTS.length; ah++) {
		AD_BLOCK_HOST_SET[AD_BLOCK_EXACT_OR_SUFFIX_HOSTS[ah]] = 1;
	}
	var POPUP_NAV_SET = Object.create(null);
	for (var ph = 0; ph < POPUP_NAV_BLOCK_HOSTS.length; ph++) {
		POPUP_NAV_SET[POPUP_NAV_BLOCK_HOSTS[ph]] = 1;
	}

	var AD_PATH_RE = /(\/pagead\/|\/adsbygoogle\.js|\/gpt\.js|\/prebid(\.min)?\.js|\/popunder(\.min)?\.js|\/adservice\/|\/adserver\/|\/vast(\.xml|tag)|\/banner_ads\/|\/sponsored_links|\/ads\/(banner|popup|popunder|interstitial|preroll|vast))/i;
	var AD_SUBDOMAIN_RE = /^(ads?|adserver|adservice|adsystem|adtech|adtrack|adclick|adimg|adcdn|banner|banners|pop|pops|popunder|popup|tracker|tracking|telemetry|metrics|pixel|pixels|beacon|beacons)\d*\./i;
	var AD_SAFE_HOST_RE = /(^|\.)(googlevideo\.com|ytimg\.com|youtube\.com|youtu\.be|fonts\.googleapis\.com|fonts\.gstatic\.com|gstatic\.com|duckduckgo\.com|bing\.com|brave\.com|startpage\.com|wikipedia\.org|github\.com|githubusercontent\.com|jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|discord\.com|discordapp\.com|roblox\.com|rbxcdn\.com|twitch\.tv|ttvnw\.net|geforcenow\.com|nvidia\.com)$/i;

	var adBlockEmitTimer = 0;

	function isAdBlockEnabled() {
		try {
			return localStorage.getItem(AD_BLOCK_STORAGE_KEY) !== "0";
		} catch (e) {
			return true;
		}
	}

	function emitAdBlockUpdate() {
		if (adBlockEmitTimer) return;
		adBlockEmitTimer = setTimeout(function () {
			adBlockEmitTimer = 0;
			try { localStorage.setItem(AD_BLOCK_COUNT_KEY, String(adBlockBlockedCount)); } catch (e) {}
			try {
				window.dispatchEvent(new CustomEvent("tsw-adblock-updated", {
					detail: { enabled: isAdBlockEnabled(), blockedCount: adBlockBlockedCount }
				}));
			} catch (e) {}
		}, 180);
	}

	function hostMatchesSet(host, setObj) {
		if (!host) return false;
		var h = host.toLowerCase();
		if (setObj[h]) return true;
		var dot = h.indexOf(".");
		while (dot !== -1) {
			h = h.slice(dot + 1);
			if (setObj[h]) return true;
			dot = h.indexOf(".");
		}
		return false;
	}

	function shouldBlockAdRequest(urlObj, isNavOrDoc, secDest) {
		if (!isAdBlockEnabled() || !urlObj) return false;
		var host = String(urlObj.hostname || "").toLowerCase();
		if (!host || host === "localhost" || host === "127.0.0.1") return false;
		if (AD_SAFE_HOST_RE.test(host)) return false;

		if (isNavOrDoc) {
			return hostMatchesSet(host, POPUP_NAV_SET);
		}
		if (hostMatchesSet(host, AD_BLOCK_HOST_SET)) return true;
		if (AD_SUBDOMAIN_RE.test(host) && (secDest === "script" || secDest === "iframe" || secDest === "image" || secDest === "empty" || secDest === "")) {
			return true;
		}
		var pathAndQuery = (urlObj.pathname || "") + (urlObj.search || "");
		if (AD_PATH_RE.test(pathAndQuery)) return true;
		return false;
	}

	function makeAdBlockedResponse(secDest, isNavOrDoc) {
		if (secDest === "script") {
			var jsBuf = typeof TextEncoder === "function" ? new TextEncoder().encode("/* tsw-adblock */").buffer : new ArrayBuffer(0);
			return {
				body: jsBuf,
				status: 200,
				statusText: "OK",
				headers: [
					["content-type", "application/javascript; charset=utf-8"],
					["cache-control", "public, max-age=3600"]
				]
			};
		}
		if (secDest === "style") {
			return {
				body: new ArrayBuffer(0),
				status: 200,
				statusText: "OK",
				headers: [["content-type", "text/css; charset=utf-8"]]
			};
		}
		if (isNavOrDoc || secDest === "iframe" || secDest === "frame") {
			var emptyHtml = "<!doctype html><html><head><meta charset=\"utf-8\"></head><body style=\"margin:0;background:transparent\"></body></html>";
			var htmlBuf = typeof TextEncoder === "function" ? new TextEncoder().encode(emptyHtml).buffer : new ArrayBuffer(0);
			return {
				body: htmlBuf,
				status: 200,
				statusText: "OK",
				headers: [["content-type", "text/html; charset=utf-8"]]
			};
		}
		return {
			body: new ArrayBuffer(0),
			status: 204,
			statusText: "No Content",
			headers: [["cache-control", "public, max-age=3600"]]
		};
	}

	window.TSWAdBlock = {
		isEnabled: isAdBlockEnabled,
		setEnabled: function (enabled) {
			try { localStorage.setItem(AD_BLOCK_STORAGE_KEY, enabled ? "1" : "0"); } catch (e) {}
			try {
				window.dispatchEvent(new CustomEvent("tsw-adblock-updated", {
					detail: { enabled: !!enabled, blockedCount: adBlockBlockedCount }
				}));
			} catch (e) {}
			return !!enabled;
		},
		getBlockedCount: function () { return adBlockBlockedCount; },
		resetCount: function () {
			adBlockBlockedCount = 0;
			try { localStorage.setItem(AD_BLOCK_COUNT_KEY, "0"); } catch (e) {}
			try {
				window.dispatchEvent(new CustomEvent("tsw-adblock-updated", {
					detail: { enabled: isAdBlockEnabled(), blockedCount: 0 }
				}));
			} catch (e) {}
		},
		shouldBlock: function (urlStr, dest) {
			try {
				return shouldBlockAdRequest(new URL(String(urlStr || "")), dest === "document", String(dest || ""));
			} catch (e) {
				return false;
			}
		}
	};

	function makeBlockedResponse(isHtml) {
		var txt = isHtml ? "<!doctype html><html><head><meta charset=\"utf-8\"></head><body></body></html>" : "";
		var buf = typeof TextEncoder === "function" ? new TextEncoder().encode(txt).buffer : new ArrayBuffer(0);
		return {
			body: buf,
			status: 451,
			statusText: "Unavailable For Legal Reasons",
			headers: [
				["content-type", isHtml ? "text/html; charset=utf-8" : "text/plain; charset=utf-8"],
				["cache-control", "no-store"]
			]
		};
	}

	function attachAdultNetworkGuard(transport) {
		if (!transport || transport.__tswGuardWrapped || typeof transport.request !== "function") {
			return transport;
		}
		transport.__tswGuardWrapped = true;
		var origRequest = transport.request.bind(transport);
		var origConnect = typeof transport.connect === "function" ? transport.connect.bind(transport) : null;

		transport.request = async function (remote, method, body, headers, signal) {
			var remoteObj = remote;
			try {
				if (!(remoteObj instanceof URL)) remoteObj = new URL(String(remote));
			} catch (e) {
				return await origRequest(remote, method, body, headers, signal);
			}

			var acceptHdr = getHeaderCI(headers, "accept").toLowerCase();
			var secDest = getHeaderCI(headers, "sec-fetch-dest").toLowerCase();
			var secMode = getHeaderCI(headers, "sec-fetch-mode").toLowerCase();
			var isNavOrDoc =
				secMode === "navigate" ||
				secDest === "document" ||
				secDest === "iframe" ||
				secDest === "frame" ||
				acceptHdr.indexOf("text/html") !== -1;

			// Built-in Ad, Tracker & Popup Blocker (applies to all users when enabled)
			if (shouldBlockAdRequest(remoteObj, secMode === "navigate" || secDest === "document", secDest)) {
				adBlockBlockedCount += 1;
				emitAdBlockUpdate();
				return makeAdBlockedResponse(secDest, secMode === "navigate" || secDest === "document");
			}

			var guard = window.TSWGuard;
			if (!guard || typeof guard.hasVip !== "function" || guard.hasVip()) {
				return await origRequest(remote, method, body, headers, signal);
			}

			// Layer 5A: Pre-request URL / domain / mirror / CDN / ad-network / query firewall
			var preCheck = guard.checkUrl(remoteObj.href, "");
			if (preCheck && preCheck.blocked) {
				if (
					isNavOrDoc ||
					(typeof guard.shouldNukeActiveTabForSubresource === "function" &&
						guard.shouldNukeActiveTabForSubresource(remoteObj.href, preCheck.kind, secDest))
				) {
					try { guard.triggerNetworkBlock(remoteObj.href, preCheck.kind || "url"); } catch (e) {}
				}
				return makeBlockedResponse(isNavOrDoc);
			}

			// Layer 4: Force Strict SafeSearch on search engines & Reddit
			var effectiveRemote = remoteObj;
			if (typeof guard.enforceSafeSearch === "function") {
				try {
					var enforced = guard.enforceSafeSearch(remoteObj);
					if (enforced instanceof URL) effectiveRemote = enforced;
				} catch (e) {}
			}

			var res = await origRequest(effectiveRemote, method, body, headers, signal);
			if (!res || guard.hasVip()) return res;

			// Layer 5B: Response headers & 3xx Location redirect firewall (catches shorteners & RTA headers)
			if (typeof guard.checkHeaders === "function") {
				var hdrCheck = guard.checkHeaders(effectiveRemote.href, res.headers);
				if (hdrCheck && hdrCheck.blocked) {
					try {
						if (res.body && typeof res.body.cancel === "function") res.body.cancel();
					} catch (e) {}
					try { guard.triggerNetworkBlock(hdrCheck.targetUrl || effectiveRemote.href, hdrCheck.reason || "header"); } catch (e) {}
					return makeBlockedResponse(true);
				}
			}

			// Layer 5C: Pre-render HTML inspection (bounded non-blocking sniff; skips safe search engines/platforms)
			var contentType = getHeaderCI(res.headers, "content-type").toLowerCase();
			var contentEnc = getHeaderCI(res.headers, "content-encoding").toLowerCase();
			var isSafePlatform =
				typeof guard.isSafePlatformHost === "function" &&
				guard.isSafePlatformHost(effectiveRemote.href);
			var isHtmlRes =
				!isSafePlatform &&
				res.status >= 200 &&
				res.status < 400 &&
				contentType.indexOf("text/html") !== -1 &&
				!/\b(gzip|br|deflate|zstd)\b/.test(contentEnc) &&
				res.body != null &&
				typeof guard.inspectHtml === "function";

			if (isHtmlRes) {
				try {
					var sniffLimit = 24576;
					var decoder = new TextDecoder("utf-8", { fatal: false });
					if (typeof res.body === "string") {
						var strCheck = guard.inspectHtml(effectiveRemote.href, res.body.slice(0, sniffLimit));
						if (strCheck && strCheck.blocked) {
							try { guard.triggerNetworkBlock(effectiveRemote.href, strCheck.reason || "html"); } catch (e) {}
							return makeBlockedResponse(true);
						}
					} else if (res.body instanceof ArrayBuffer || ArrayBuffer.isView(res.body)) {
						var bytes = res.body instanceof ArrayBuffer
							? new Uint8Array(res.body)
							: new Uint8Array(res.body.buffer, res.body.byteOffset, res.body.byteLength);
						var sliceText = decoder.decode(bytes.subarray(0, Math.min(bytes.length, sniffLimit)));
						var bufCheck = guard.inspectHtml(effectiveRemote.href, sliceText);
						if (bufCheck && bufCheck.blocked) {
							try { guard.triggerNetworkBlock(effectiveRemote.href, bufCheck.reason || "html"); } catch (e) {}
							return makeBlockedResponse(true);
						}
					} else if (typeof res.body.getReader === "function") {
						var reader = res.body.getReader();
						var bufferedChunks = [];
						var totalBytes = 0;
						var doneReading = false;
						var pendingRead = null;
						var deadlineAt = Date.now() + 900;
						var sniffTimedOut = false;

						try {
							while (totalBytes < sniffLimit) {
								var remainingMs = deadlineAt - Date.now();
								if (remainingMs <= 0) {
									sniffTimedOut = true;
									break;
								}
								pendingRead = reader.read();
								var timerId = null;
								var step = await Promise.race([
									pendingRead.then(function (r) { return { kind: "data", res: r }; }),
									new Promise(function (resolve) {
										timerId = setTimeout(function () { resolve({ kind: "timeout" }); }, remainingMs);
									})
								]);
								if (timerId != null) clearTimeout(timerId);
								if (step.kind === "timeout") {
									sniffTimedOut = true;
									break;
								}
								pendingRead = null;
								if (step.res.done) {
									doneReading = true;
									break;
								}
								if (step.res.value && step.res.value.byteLength) {
									bufferedChunks.push(step.res.value);
									totalBytes += step.res.value.byteLength;
								}
							}
						} catch (readErr) {
							pendingRead = null;
							doneReading = true;
						}

						var merged = new Uint8Array(totalBytes);
						var off = 0;
						for (var c = 0; c < bufferedChunks.length; c++) {
							merged.set(bufferedChunks[c], off);
							off += bufferedChunks[c].byteLength;
						}
						var blockedByHtml = false;
						if (totalBytes > 0) {
							try {
								var htmlHead = decoder.decode(merged);
								var streamCheck = guard.inspectHtml(effectiveRemote.href, htmlHead);
								if (streamCheck && streamCheck.blocked) {
									blockedByHtml = true;
									try { reader.cancel(); } catch (e) {}
									try { guard.triggerNetworkBlock(effectiveRemote.href, streamCheck.reason || "html"); } catch (e) {}
								}
							} catch (inspectErr) {}
						}
						if (blockedByHtml) {
							return makeBlockedResponse(true);
						}

						if (doneReading && !pendingRead) {
							res.body = merged.buffer;
						} else {
							var outIdx = 0;
							res.body = new ReadableStream({
								pull: function (ctrl) {
									if (outIdx < bufferedChunks.length) {
										ctrl.enqueue(bufferedChunks[outIdx++]);
										return;
									}
									if (doneReading && !pendingRead) {
										ctrl.close();
										return;
									}
									var nextPromise = pendingRead || reader.read();
									pendingRead = null;
									return nextPromise.then(function (next) {
										if (next.done) {
											doneReading = true;
											ctrl.close();
										} else {
											if (next.value && next.value.byteLength) ctrl.enqueue(next.value);
										}
									}, function () {
										doneReading = true;
										try { ctrl.close(); } catch (e) {}
									});
								},
								cancel: function (reason) {
									try { return reader.cancel(reason); } catch (e) {}
								}
							});
						}
					}
				} catch (sniffErr) {}
			}

			return res;
		};

		if (origConnect) {
			transport.connect = function (url, protocols, requestHeaders, onopen, onmessage, onclose, onerror) {
				try {
					var wsObj = new URL(String(url || ""));
					if (shouldBlockAdRequest(wsObj, false, "websocket")) {
						adBlockBlockedCount += 1;
						emitAdBlockUpdate();
						setTimeout(function () {
							try { onclose(1000, "Blocked"); } catch (e) {}
						}, 0);
						return [function () {}, function () {}];
					}
				} catch (e) {}
				var guard = window.TSWGuard;
				if (guard && typeof guard.hasVip === "function" && !guard.hasVip()) {
					var wsUrl = String(url || "");
					var wsCheck = guard.checkUrl(wsUrl, "");
					if (wsCheck && wsCheck.blocked) {
						try {
							if (typeof guard.shouldNukeActiveTabForSubresource === "function" && guard.shouldNukeActiveTabForSubresource(wsUrl, wsCheck.kind, "websocket")) {
								guard.triggerNetworkBlock(wsUrl, "ws-" + (wsCheck.kind || "blocked"));
							}
						} catch (e) {}
						setTimeout(function () {
							try { onerror("Blocked"); } catch (e) {}
							try { onclose(1008, "Blocked"); } catch (e) {}
						}, 0);
						return [function () {}, function () {}];
					}
				}
				return origConnect(url, protocols, requestHeaders, onopen, onmessage, onclose, onerror);
			};
		}

		return transport;
	}

	function escapeHtml(str) {
		return String(str == null ? "" : str)
			.replace(/&/g, "&amp;")
			.replace(/</g, "&lt;")
			.replace(/>/g, "&gt;")
			.replace(/"/g, "&quot;")
			.replace(/'/g, "&#39;");
	}

	function describeUpstreamError(err) {
		var msg = String((err && err.message) || err || "");
		var codeMatch = msg.match(/\berror code (\d+)\b/i);
		var code = codeMatch ? parseInt(codeMatch[1], 10) : 0;
		if (code === 6) {
			return {
				title: "Site could not be found",
				detail: "The domain name could not be resolved (ERR_NAME_NOT_RESOLVED). Check the address for typos.",
				codeLabel: "ERR_NAME_NOT_RESOLVED"
			};
		}
		if (code === 7 || code === 28) {
			return {
				title: "Couldn't reach this site",
				detail: "The remote server refused the connection or timed out (ERR_CONNECTION_TIMED_OUT).",
				codeLabel: "ERR_CONNECTION_TIMED_OUT"
			};
		}
		if (code === 35 || code === 51 || code === 60) {
			return {
				title: "Secure connection failed",
				detail: "The site's SSL handshake failed when connecting through the proxy.",
				codeLabel: "SSL handshake failed"
			};
		}
		if (code === 52 || code === 55 || code === 56) {
			return {
				title: "This site didn't send a response",
				detail: "The remote server closed the connection without sending any data (ERR_EMPTY_RESPONSE). The site may be offline or blocking proxy traffic.",
				codeLabel: "ERR_EMPTY_RESPONSE"
			};
		}
		return {
			title: "This site can't be reached",
			detail: "The proxy couldn't load this page right now. Try reloading in a moment.",
			codeLabel: "502 Bad Gateway"
		};
	}

	function buildUpstreamErrorHtml(targetUrl, err) {
		var info = describeUpstreamError(err);
		var safeUrl = escapeHtml(targetUrl || "");
		var safeTitle = escapeHtml(info.title);
		var safeDetail = escapeHtml(info.detail);
		var safeCode = escapeHtml(info.codeLabel);
		return (
			"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
			"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
			"<title>" + safeTitle + "</title>" +
			"<style>" +
			"html,body{margin:0;height:100%;background:#0b101b;color:#e6edf7;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}" +
			"body{display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box}" +
			".card{max-width:460px;width:100%;background:#121a2b;border:1px solid rgba(255,255,255,.1);border-radius:16px;padding:24px;box-shadow:0 18px 48px rgba(0,0,0,.45)}" +
			"h1{margin:0 0 10px;font-size:20px;line-height:1.3;color:#f8fafc}" +
			"p{margin:0 0 14px;font-size:14px;line-height:1.55;color:#a5b4cc}" +
			".url{margin:0 0 14px;padding:8px 10px;border-radius:8px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07);font-size:12px;color:#cbd5e1;word-break:break-all}" +
			".code{font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:#7c8da8;margin-bottom:16px}" +
			"button{appearance:none;border:0;border-radius:10px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer;background:#3b82f6;color:#fff}" +
			"button:hover{background:#2563eb}" +
			"</style></head><body><main class=\"card\">" +
			"<h1>" + safeTitle + "</h1>" +
			"<p>" + safeDetail + "</p>" +
			(safeUrl ? "<div class=\"url\">" + safeUrl + "</div>" : "") +
			"<div class=\"code\">" + safeCode + "</div>" +
			"<button type=\"button\" onclick=\"location.reload()\">Try again</button>" +
			"</main></body></html>"
		);
	}

	function attachFrameErrorHandler(tabFrame) {
		if (!tabFrame || !tabFrame.hooks || !tabFrame.hooks.error || !tabFrame.hooks.error.request) return;
		var Tap = window.$scramjet && window.$scramjet.Tap;
		if (!Tap || typeof Tap.tap !== "function") return;
		Tap.tap(tabFrame.hooks.error.request, function (ctx, props) {
			var rawReq = ctx && ctx.rawrequest;
			var err = ctx && ctx.error;
			props.suppressError = true;
			var dest = rawReq && rawReq.destination;
			var mode = rawReq && rawReq.mode;
			var isDocument = dest === "document" || dest === "iframe" || mode === "navigate";
			if (isDocument) {
				var targetUrl = "";
				try {
					if (rawReq && rawReq.rawUrl) {
						if (window.$scramjet && typeof window.$scramjet.unrewriteUrl === "function" && tabFrame.context) {
							targetUrl = window.$scramjet.unrewriteUrl(rawReq.rawUrl, tabFrame.context) || "";
						}
						if (!targetUrl) {
							var parsed = new URL(rawReq.rawUrl);
							var prefixPath = new URL(tabFrame.prefix, location.origin).pathname;
							if (parsed.pathname.indexOf(prefixPath) === 0) {
								var encodedPart = parsed.pathname.slice(prefixPath.length);
								var decoder = controller && controller.config && controller.config.codec && controller.config.codec.decode;
								targetUrl = typeof decoder === "function" ? decoder(encodedPart) : decodeURIComponent(encodedPart);
							}
						}
					}
				} catch (e) {}
				props.setResponse = {
					body: buildUpstreamErrorHtml(targetUrl, err),
					status: 502,
					statusText: "Bad Gateway",
					headers: [
						["content-type", "text/html; charset=utf-8"],
						["cache-control", "no-store"]
					]
				};
				return;
			}
			props.setResponse = {
				body: "",
				status: 502,
				statusText: "Bad Gateway",
				headers: [
					["content-type", "text/plain; charset=utf-8"],
					["cache-control", "no-store"]
				]
			};
		});
	}

	async function initStreamingLibcurl(wispUrl, cacheBust, proxyCfg) {
		var connLimits = (proxyCfg && proxyCfg.connections) || [80, 32, 6];
		var mod = await import("/files/wasm/libcurl.mjs" + cacheBust);
		var libcurl = mod && (mod.libcurl || mod.default);
		if (!libcurl || typeof libcurl.load_wasm !== "function") {
			throw new Error("Streaming transport runtime did not expose load_wasm.");
		}
		if (!libcurl.ready) {
			await libcurl.load_wasm("/files/wasm/libcurl.wasm");
		}
		if (!libcurl.ready) {
			throw new Error("Streaming transport runtime did not become ready.");
		}
		libcurl.logger = function (type, text) {
			if (type === "error" && /Request ".*" failed with error code \d+/i.test(String(text || ""))) {
				console.warn(text);
				return;
			}
			if (type === "warn") console.warn(text);
			else if (type === "error") console.error(text);
			else console.log(text);
		};
		libcurl.transport = "wisp";
		libcurl.set_websocket(wispUrl);
		patchLibcurlSessionProto(libcurl.HTTPSession);
		var session = new libcurl.HTTPSession({});
		if (typeof session.set_connections === "function") {
			session.set_connections(connLimits[0], connLimits[1], connLimits[2]);
		}
		activeTransportLabel = "Libcurl (Streaming · Wisp)";
		return attachTransientRetry({
			session: session,
			wisp: wispUrl,
			transport: "wisp",
			connections: connLimits,
			ready: true,
			init: function () { return Promise.resolve(); },
			meta: function () { return Promise.resolve(); },
			request: async function (remote, method, body, headers, signal) {
				var payload = await this.session.fetch(remote.href, {
					method: method,
					headers: headersToObject(headers),
					body: body,
					redirect: "manual",
					signal: signal
				});
				return {
					body: payload.body,
					headers: payload.raw_headers,
					status: payload.status,
					statusText: payload.statusText
				};
			},
			connect: function (url, protocols, requestHeaders, onopen, onmessage, onclose, onerror) {
				var socket = new libcurl.WebSocket(url.toString(), protocols, {
					headers: headersToObject(requestHeaders)
				});
				socket.binaryType = "arraybuffer";
				socket.onopen = function () { onopen("", ""); };
				socket.onclose = function (event) { onclose(event.code, event.reason); };
				socket.onerror = function () { onerror(""); };
				socket.onmessage = function (event) { onmessage(event.data); };
				return [
					function (data) { socket.send(data); },
					function (code, reason) { socket.close(code, reason); }
				];
			}
		}, proxyCfg);
	}

	async function initBundledLibcurl(wispUrl, cacheBust, proxyCfg) {
		var connLimits = (proxyCfg && proxyCfg.connections) || [80, 32, 6];
		var abortErr = null;
		var abortReject = null;
		function onAbort(ev) {
			var detail = ev && ev.detail != null ? String(ev.detail) : "WASM initialization aborted.";
			abortErr = new Error("Transport aborted: " + detail);
			if (abortReject) abortReject(abortErr);
		}
		document.addEventListener("libcurl_abort", onAbort, { once: true });
		try {
			var transportModule = await import("/files/net/index.mjs" + cacheBust);
			var LibcurlClient = transportModule.default;
			if (typeof LibcurlClient !== "function") {
				throw new Error("Bundled transport did not load.");
			}
			var transport = new LibcurlClient({
				wisp: wispUrl,
				connections: connLimits
			});
			if (abortErr) throw abortErr;
			if (typeof transport.init === "function") {
				var abortPromise = new Promise(function (_, reject) {
					abortReject = reject;
				});
				await Promise.race([transport.init(), abortPromise]);
			}
			activeTransportLabel = "Libcurl (Bundled · Wisp)";
			return attachTransientRetry(transport, proxyCfg);
		} finally {
			document.removeEventListener("libcurl_abort", onAbort);
		}
	}

	function decodeBareMeta(rawB64) {
		if (!rawB64) return { status: 502, statusText: "Bad Gateway", headers: [] };
		var bin = atob(rawB64);
		var bytes = new Uint8Array(bin.length);
		for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
		return JSON.parse(new TextDecoder().decode(bytes));
	}

	async function initBareTransport(wispUrl, proxyCfg) {
		var pingRes = await fetch("/api/bare?ping=1", { cache: "no-store" });
		if (!pingRes.ok) {
			throw new Error("Bare HTTP relay is unavailable (HTTP " + pingRes.status + ").");
		}
		var lazyWsLibcurl = null;
		activeTransportLabel = "Bare (Server HTTP Relay)";
		var rawBareRequest = async function (remote, method, body, headers, signal) {
			var upperMethod = String(method || "GET").toUpperCase();
			var reqHeaders = {
				"x-bare-url": remote.href,
				"x-bare-method": upperMethod,
				"x-bare-headers": JSON.stringify(headersToPairs(headers))
			};
			var init = {
				method: "POST",
				headers: reqHeaders,
				signal: signal
			};
			if (upperMethod !== "GET" && upperMethod !== "HEAD" && body != null) {
				init.body = body;
			}
			var res = await fetch("/api/bare", init);
			var metaRaw = res.headers.get("x-bare-response");
			if (!metaRaw) {
				var errTxt = "";
				try { errTxt = await res.text(); } catch (e) {}
				throw new Error(errTxt || ("Bare relay failed with HTTP " + res.status));
			}
			var meta = decodeBareMeta(metaRaw);
			return {
				body: upperMethod === "HEAD" ? new ArrayBuffer(0) : (res.body || await res.arrayBuffer()),
				headers: Array.isArray(meta.headers) ? meta.headers : [],
				status: typeof meta.status === "number" ? meta.status : 200,
				statusText: meta.statusText || ""
			};
		};
		return attachAdultNetworkGuard({
			transport: "bare",
			wisp: wispUrl,
			ready: true,
			__tswRawRequest: rawBareRequest,
			init: function () { return Promise.resolve(); },
			meta: function () { return Promise.resolve(); },
			request: rawBareRequest,
			connect: function (url, protocols, requestHeaders, onopen, onmessage, onclose, onerror) {
				var closed = false;
				var queued = [];
				var activePair = null;
				if (!lazyWsLibcurl) {
					lazyWsLibcurl = initStreamingLibcurl(wispUrl, "", proxyCfg);
				}
				lazyWsLibcurl.then(function (t) {
					if (closed) return;
					activePair = t.connect(url, protocols, requestHeaders, function (ext, proto) {
						onopen(ext, proto);
						while (queued.length && !closed) {
							try { activePair[0](queued.shift()); } catch (e) {}
						}
					}, onmessage, onclose, onerror);
				}).catch(function () {
					if (!closed) {
						try { onerror("WebSocket relay unavailable"); } catch (e) {}
						try { onclose(1006, "WebSocket relay unavailable"); } catch (e) {}
					}
				});
				return [
					function (data) {
						if (activePair) activePair[0](data);
						else if (!closed && queued.length < 64) queued.push(data);
					},
					function (code, reason) {
						closed = true;
						queued.length = 0;
						if (activePair) activePair[1](code, reason);
					}
				];
			}
		});
	}

	async function prepareTransport(proxyCfg, isRetry) {
		if (cachedTransport && cachedTransport.ready && (cachedTransport.session || cachedTransport.transport === "bare")) {
			return cachedTransport;
		}
		if (inFlightTransport && !isRetry) {
			return inFlightTransport;
		}
		if (isRetry) {
			libcurlGeneration += 1;
		}
		var cacheBust = libcurlGeneration > 0 ? ("?v=" + libcurlGeneration) : "";
		var wispUrl = proxyCfg.wispUrl;
		var mode = proxyCfg.transport;

		inFlightTransport = (async function () {
			if (mode === "bare" || wasmGloballyBroken) {
				var bare = await withTimeout(initBareTransport(wispUrl, proxyCfg), 12000, "Bare relay timed out.");
				cachedTransport = bare;
				return bare;
			}
			if (mode === "libcurl-stream") {
				var streamOnly = await withTimeout(
					initStreamingLibcurl(wispUrl, cacheBust, proxyCfg),
					22000,
					"Libcurl streaming transport timed out."
				);
				cachedTransport = streamOnly;
				return streamOnly;
			}
			if (mode === "libcurl-bundled") {
				var bundledOnly = await withTimeout(
					initBundledLibcurl(wispUrl, cacheBust, proxyCfg),
					22000,
					"Libcurl bundled transport timed out."
				);
				cachedTransport = bundledOnly;
				return bundledOnly;
			}
			// Auto mode: Streaming Libcurl -> Bundled Libcurl -> Bare HTTP Relay
			try {
				var streamingTransport = await withTimeout(
					initStreamingLibcurl(wispUrl, cacheBust, proxyCfg),
					22000,
					"Transport timed out while initializing."
				);
				cachedTransport = streamingTransport;
				return streamingTransport;
			} catch (streamErr) {
				console.warn("Streaming transport fell back to bundled transport:", streamErr && streamErr.message ? streamErr.message : streamErr);
				libcurlGeneration += 1;
				var fallbackBust = "?v=" + libcurlGeneration;
				try {
					var bundledTransport = await withTimeout(
						initBundledLibcurl(wispUrl, fallbackBust, proxyCfg),
						22000,
						"Transport timed out while initializing."
					);
					cachedTransport = bundledTransport;
					return bundledTransport;
				} catch (bundledErr) {
					console.warn("Bundled transport fell back to Bare HTTP relay:", bundledErr && bundledErr.message ? bundledErr.message : bundledErr);
					var bareFallback = await withTimeout(initBareTransport(wispUrl, proxyCfg), 12000, "Bare relay timed out.");
					cachedTransport = bareFallback;
					return bareFallback;
				}
			}
		})();

		try {
			return await inFlightTransport;
		} catch (err) {
			inFlightTransport = null;
			cachedTransport = null;
			throw err;
		}
	}

	async function setupCore(isRetry) {
		var proxyCfg = readProxyConfig();

		if (proxyCfg.transport !== "bare") {
			preloadAsset("/files/wasm/libcurl.wasm", "fetch", true);
			preloadAsset("/files/wasm/libcurl.mjs", "script", true);
		}
		preloadAsset("/files/ctrl/controller.api.js", "script", false);

		var results = await Promise.all([
			ensureServiceWorkerReady(isRetry),
			loadCoreScripts(),
			prepareTransport(proxyCfg, isRetry)
		]);

		var serviceworker = results[0];
		var transport = attachAdultNetworkGuard(results[2]);

		var api = window.$scramjetController;
		if (!api || typeof api.Controller !== "function") {
			throw new Error("Core controller bundle did not load.");
		}

		var activeCodec = buildCodec(proxyCfg.codec);

		controller = new api.Controller({
			serviceworker: serviceworker,
			transport: transport,
			config: {
				prefix: "/lib/core/",
				scramjetPath: "/lib/core/scramjet.js",
				wasmPath: "/lib/core/scramjet.wasm",
				injectPath: "/files/ctrl/controller.inject.js",
				codec: activeCodec
			}
		});
		var waitResolved = false;
		var portRetryTimer = setTimeout(function () {
			if (!waitResolved && controller && typeof controller.setupMessagePort === "function") {
				try {
					if (serviceworker && typeof serviceworker.postMessage === "function") {
						serviceworker.postMessage({ $tsw$claim: true });
					}
					controller.setupMessagePort();
				} catch (e) {}
			}
		}, 900);
		try {
			await withTimeout(controller.wait(), 15000, "Service worker controller handshake timed out.");
			waitResolved = true;
		} finally {
			clearTimeout(portRetryTimer);
		}

		// Keep the service worker alive; this is a message, not a network request.
		if (keepaliveTimer) clearInterval(keepaliveTimer);
		keepaliveTimer = setInterval(function () {
			navigator.serviceWorker.controller && navigator.serviceWorker.controller.postMessage("keepalive");
		}, 15000);
	}

	async function setup(isRetry) {
		try {
			await withTimeout(setupCore(isRetry), 42000, "Engine startup timed out.");
		} catch (firstErr) {
			if (isRetry) throw firstErr;
			console.warn("TSW runtime initial setup retrying once:", firstErr && firstErr.message ? firstErr.message : firstErr);
			await new Promise(function (resolve) { setTimeout(resolve, 600); });
			await withTimeout(setupCore(true), 42000, "Engine startup timed out.");
		}
	}

	var ready = null;
	var started = false;

	function ensureReady() {
		if (!ready || readyFailed) {
			var isRetry = readyFailed;
			readyFailed = false;
			started = true;
			if (window.TSWEngine) {
				window.TSWEngine.started = true;
				window.TSWEngine.lastError = null;
			}
			emitEngineState(null, null);
			ready = setup(isRetry).then(function () {
				if (window.TSWEngine) window.TSWEngine.lastError = null;
				emitEngineState(true, null);
			}).catch(function (err) {
				readyFailed = true;
				if (window.TSWEngine) window.TSWEngine.lastError = err;
				emitEngineState(false, err);
				console.error(isRetry ? "TSW runtime retry failed:" : "TSW runtime setup failed:", err);
				throw err;
			});
			if (window.TSWEngine) window.TSWEngine.ready = ready;
		}
		return ready;
	}

	var framesByContainer = new WeakMap();
	var activeFrame = null;

	function resetEngineState() {
		try {
			if (cachedTransport && cachedTransport.session && typeof cachedTransport.session.close === "function") {
				cachedTransport.session.close();
			}
		} catch (e) {}
		cachedTransport = null;
		inFlightTransport = null;
		controller = null;
		ready = null;
		readyFailed = false;
		activeFrame = null;
		framesByContainer = new WeakMap();
		libcurlGeneration += 1;
	}

	async function reconfigure() {
		resetEngineState();
		return ensureReady();
	}

	function testConnection(overrideCfg) {
		var cfg = readProxyConfig();
		var transportMode = (overrideCfg && overrideCfg.transport) || cfg.transport;
		var wispMode = (overrideCfg && overrideCfg.wispMode) || cfg.wispMode;
		var wispCustom = overrideCfg && overrideCfg.wispCustom != null
			? normalizeWispUrl(overrideCfg.wispCustom)
			: cfg.wispCustom;

		if (transportMode === "bare") {
			var t0 = performance.now();
			return fetch("/api/bare?ping=1", { cache: "no-store" })
				.then(function (r) {
					if (!r.ok) throw new Error("HTTP " + r.status);
					return r.json();
				})
				.then(function () {
					return { ok: true, ms: Math.round(performance.now() - t0), label: "Bare HTTP Relay" };
				})
				.catch(function (err) {
					return { ok: false, ms: null, label: "Bare HTTP Relay", error: err && err.message ? err.message : "Unreachable" };
				});
		}

		var testUrl = defaultBuiltinWispUrl();
		if (wispMode === "cloudrun") testUrl = CLOUDRUN_WISP_URL;
		else if (wispMode === "custom") {
			if (!wispCustom) {
				return Promise.resolve({ ok: false, ms: null, label: "Custom Wisp", error: "Enter a valid wss:// Wisp URL first." });
			}
			testUrl = wispCustom;
		}

		return new Promise(function (resolve) {
			var t0 = performance.now();
			var done = false;
			var ws;
			function finish(ok, errMsg) {
				if (done) return;
				done = true;
				clearTimeout(timer);
				try { if (ws) ws.close(); } catch (e) {}
				resolve({
					ok: ok,
					ms: ok ? Math.round(performance.now() - t0) : null,
					label: testUrl,
					error: errMsg || null
				});
			}
			var timer = setTimeout(function () { finish(false, "Timed out after 7s"); }, 7000);
			try {
				ws = new WebSocket(testUrl);
				ws.onopen = function () { finish(true); };
				ws.onerror = function () { finish(false, "WebSocket handshake failed"); };
				ws.onclose = function () { finish(false, "Connection closed before ready"); };
			} catch (e) {
				finish(false, e && e.message ? e.message : "Invalid Wisp URL");
			}
		});
	}

	function decodeFrameUrl(targetFrame) {
		try {
			if (!targetFrame || !targetFrame.element || !targetFrame.prefix) return undefined;
			var href = targetFrame.element.contentWindow.location.href;
			if (!href || href === "about:blank") return undefined;
			if (window.$scramjet && typeof window.$scramjet.unrewriteUrl === "function" && targetFrame.context) {
				var unrewritten = window.$scramjet.unrewriteUrl(href, targetFrame.context);
				if (unrewritten && /^https?:\/\//i.test(unrewritten)) return unrewritten;
			}
			var current = new URL(href);
			var prefixPath = new URL(targetFrame.prefix, location.origin).pathname;
			if (current.pathname.indexOf(prefixPath) !== 0) return undefined;
			var encoded = current.pathname.slice(prefixPath.length);
			if (!encoded) return undefined;
			var decoder = controller && controller.config && controller.config.codec && controller.config.codec.decode;
			var decoded = typeof decoder === "function" ? decoder(encoded) : decodeURIComponent(encoded);
			return /^https?:\/\//i.test(decoded) ? decoded : undefined;
		} catch (e) {
			return undefined;
		}
	}

	function win() {
		try {
			return activeFrame && activeFrame.element && activeFrame.element.contentWindow;
		} catch (e) {
			return null;
		}
	}

	function clearContainerContent(container) {
		container.innerHTML = "";
	}

	function prewarmOnUrlFocus(ev) {
		var el = ev && ev.target;
		if (!el || started) return;
		if (el.id === "home-input" || el.id === "addr") {
			document.removeEventListener("focusin", prewarmOnUrlFocus, true);
			Promise.resolve(ensureReady()).catch(function () {});
		}
	}
	if (typeof document !== "undefined") {
		document.addEventListener("focusin", prewarmOnUrlFocus, true);
	}

	window.TSWEngine = {
		ready: ready,
		started: started,
		lastError: null,
		ensureReady: ensureReady,
		reconfigure: reconfigure,
		testConnection: testConnection,
		getConfig: function () {
			var c = readProxyConfig();
			c.activeTransportLabel = activeTransportLabel;
			return c;
		},
		getWispUrl: function () {
			return readProxyConfig().wispUrl;
		},
		normalizeWispUrl: normalizeWispUrl,
		setActiveContainer: function (container) {
			if (!container) return;
			var existing = framesByContainer.get(container);
			if (existing) activeFrame = existing;
		},
		decodeContainerUrl: function (container) {
			if (!container) return undefined;
			var existing = framesByContainer.get(container);
			return existing ? decodeFrameUrl(existing) : undefined;
		},
		open: function (url, container) {
			if (!controller) throw new Error("Runtime is not ready.");
			var tabFrame = framesByContainer.get(container);
			if (!tabFrame || tabFrame.element.parentNode !== container) {
				clearContainerContent(container);
				var iframe = document.createElement("iframe");
				iframe.className = "sj-frame";
				iframe.style.width = "100%";
				iframe.style.height = "100%";
				iframe.style.border = "0";
				var plugins = [];
				var utils = window.$scramjetUtils;
				if (utils && typeof utils.UrlWatcherPlugin === "function") {
					plugins.push(new utils.UrlWatcherPlugin(function (navUrl) {
						if (navUrl && /^https?:\/\//i.test(navUrl) && loadCb) {
							loadCb(navUrl, container);
						}
					}));
				}
				tabFrame = controller.createFrame(iframe, { plugins: plugins });
				attachFrameErrorHandler(tabFrame);
				tabFrame.element.addEventListener("load", function () {
					if (loadCb) loadCb(decodeFrameUrl(tabFrame), container);
				});
				framesByContainer.set(container, tabFrame);
				container.appendChild(tabFrame.element);
			}
			activeFrame = tabFrame;
			tabFrame.go(url);
			return tabFrame;
		},
		back: function () {
			if (activeFrame && typeof activeFrame.back === "function") return activeFrame.back();
			var w = win();
			if (w) w.history.back();
		},
		forward: function () {
			if (activeFrame && typeof activeFrame.forward === "function") return activeFrame.forward();
			var w = win();
			if (w) w.history.forward();
		},
		reload: function () {
			if (activeFrame && typeof activeFrame.reload === "function") return activeFrame.reload();
			var w = win();
			if (w) w.location.reload();
		},
		onload: function (cb) {
			loadCb = cb;
		}
	};
})();
