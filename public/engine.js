"use strict";

/*
 * TSW browser engine bridge for Scramjet v2.
 * Keeps the existing window.TSWEngine interface used by the TSW UI.
 */
(function () {
	var controller = null;
	var loadCb = null;
	var readyFailed = false;
	var keepaliveTimer = null;
	var cachedTransport = null;
	var inFlightTransport = null;
	var libcurlGeneration = 0;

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
			window.dispatchEvent(new CustomEvent("tsw-engine-state", { detail: { ok: ok, error: err || null } }));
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

	function waitForController(registration, targetWorker, msTimeout) {
		var desired = targetWorker || registration.active;
		if (navigator.serviceWorker.controller && navigator.serviceWorker.controller === desired) {
			return Promise.resolve(navigator.serviceWorker.controller);
		}
		try {
			if (desired && typeof desired.postMessage === "function") {
				desired.postMessage({ $tsw$claim: true });
			}
		} catch (e) {}
		return new Promise(function (resolve, reject) {
			var timeout = setTimeout(function () {
				navigator.serviceWorker.removeEventListener("controllerchange", changed);
				var current = navigator.serviceWorker.controller;
				if (
					current &&
					current.state === "activated" &&
					/\/(?:server-response-sw|sw)\.js(?:\?|$)/i.test(current.scriptURL || "")
				) {
					resolve(current);
					return;
				}
				reject(new Error("Service worker is not controlling this tab yet. Reload the page normally to activate the proxy."));
			}, msTimeout || 8000);
			function changed() {
				var active = navigator.serviceWorker.controller;
				var target = registration.active || desired;
				if (active && (active === target || active === desired || /\/(?:server-response-sw|sw)\.js(?:\?|$)/i.test(active.scriptURL || ""))) {
					clearTimeout(timeout);
					navigator.serviceWorker.removeEventListener("controllerchange", changed);
					resolve(active);
				}
			}
			navigator.serviceWorker.addEventListener("controllerchange", changed);
		});
	}

	async function resolveActivatedWorker(registration) {
		var currentCtrl = navigator.serviceWorker.controller;
		if (
			currentCtrl &&
			currentCtrl.state === "activated" &&
			registration.active === currentCtrl &&
			!registration.waiting &&
			!registration.installing &&
			/\/(?:server-response-sw|sw)\.js(?:\?|$)/i.test(currentCtrl.scriptURL || "")
		) {
			return currentCtrl;
		}
		for (var attempt = 0; attempt < 2; attempt++) {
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
				(registration.active && registration.active.state === "activated" && registration.active) ||
				(readyReg && readyReg.active && readyReg.active.state === "activated" && readyReg.active) ||
				(navigator.serviceWorker.controller &&
					navigator.serviceWorker.controller.state === "activated" &&
					/\/(?:server-response-sw|sw)\.js(?:\?|$)/i.test(navigator.serviceWorker.controller.scriptURL || "") &&
					navigator.serviceWorker.controller);
			if (candidate) return candidate;
			if (navigator.serviceWorker.getRegistration) {
				var latest = await navigator.serviceWorker.getRegistration("/");
				if (latest) registration = latest;
			}
			await new Promise(function (resolve) { setTimeout(resolve, 200); });
		}
		return null;
	}

	async function ensureServiceWorkerReady(isRetry) {
		if (typeof registerSW !== "function") {
			throw new Error("Service worker registration helper is missing.");
		}
		var registration = await withTimeout(registerSW(), 10000, "Service worker registration timed out.");
		var serviceworker = await resolveActivatedWorker(registration);
		if (!serviceworker) {
			if (isRetry && registration && typeof registration.update === "function") {
				try { await withTimeout(registration.update(), 5000, "Service worker update timed out."); } catch (e) {}
			} else {
				registration = await withTimeout(registerSW(), 10000, "Service worker registration timed out.");
			}
			serviceworker = await resolveActivatedWorker(registration);
		}
		if (!serviceworker || serviceworker.state !== "activated") {
			throw new Error("Scramjet service worker did not activate.");
		}
		if (navigator.serviceWorker.controller !== serviceworker) {
			var alreadyActivated = !registration.installing && !registration.waiting && serviceworker.state === "activated";
			serviceworker = await waitForController(registration, serviceworker, alreadyActivated ? 4500 : 10000);
		}
		return serviceworker;
	}

	async function loadScramjetScripts() {
		preloadAsset("/scram/scramjet.wasm", "fetch", true);

		var pending = [];
		if (!window.$scramjet) pending.push(loadScript("/scram/scramjet.js"));
		if (!window.$scramjetController) pending.push(loadScript("/controller/controller.api.js"));
		if (!window.$scramjetUtils) pending.push(loadScript("/utils/scramjet-utils.js"));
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

	function attachTransientRetry(transport) {
		if (!transport || transport.__tswRetryWrapped || typeof transport.request !== "function") {
			return transport;
		}
		transport.__tswRetryWrapped = true;
		var origTransportRequest = transport.request.bind(transport);
		var resetSessionPromise = null;
		var resetLibcurlSession = function () {
			if (resetSessionPromise) return resetSessionPromise;
			resetSessionPromise = Promise.resolve().then(function () {
				if (transport.session && typeof transport.session.constructor === "function") {
					var prevSession = transport.session;
					var SessionCtor = prevSession.constructor;
					var freshSession = new SessionCtor({ proxy: transport.proxy });
					if (typeof freshSession.set_connections === "function") {
						freshSession.set_connections(80, 32, 6);
					}
					transport.session = freshSession;
					setTimeout(function () {
						try {
							if (prevSession && typeof prevSession.close === "function") {
								prevSession.close();
							}
						} catch (e) {}
					}, 5000);
				}
			}).finally(function () {
				setTimeout(function () {
					resetSessionPromise = null;
				}, 250);
			});
			return resetSessionPromise;
		};

		transport.request = async function (remote, method, body, headers, signal) {
			var replayableBody =
				body == null ||
				typeof body === "string" ||
				body instanceof ArrayBuffer ||
				ArrayBuffer.isView(body);
			var maxAttempts = replayableBody ? 3 : 1;
			var lastErr;
			for (var attempt = 1; attempt <= maxAttempts; attempt++) {
				try {
					return await origTransportRequest(remote, method, body, headers, signal);
				} catch (err) {
					lastErr = err;
					var msg = String((err && err.message) || err || "");
					var isTransient = /\berror code (?:7|35|52|55|56)\b/i.test(msg);
					if (!isTransient || attempt >= maxAttempts || (signal && signal.aborted)) {
						throw err;
					}
					await resetLibcurlSession();
					await new Promise(function (resolve) {
						setTimeout(resolve, 120 * attempt);
					});
				}
			}
			throw lastErr;
		};
		return transport;
	}

	async function initStreamingLibcurl(wispUrl, cacheBust) {
		var mod = await import("/libcurl-js/libcurl.mjs" + cacheBust);
		var libcurl = mod && (mod.libcurl || mod.default);
		if (!libcurl || typeof libcurl.load_wasm !== "function") {
			throw new Error("Streaming libcurl runtime did not expose load_wasm.");
		}
		if (!libcurl.ready) {
			await libcurl.load_wasm("/libcurl-js/libcurl.wasm");
		}
		if (!libcurl.ready) {
			throw new Error("Streaming libcurl runtime did not become ready.");
		}
		libcurl.transport = "wisp";
		libcurl.set_websocket(wispUrl);
		var session = new libcurl.HTTPSession({});
		if (typeof session.set_connections === "function") {
			session.set_connections(80, 32, 6);
		}
		return attachTransientRetry({
			session: session,
			wisp: wispUrl,
			transport: "wisp",
			connections: [80, 32, 6],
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
		});
	}

	async function initBundledLibcurl(wispUrl, cacheBust) {
		var abortErr = null;
		var abortReject = null;
		function onAbort(ev) {
			var detail = ev && ev.detail != null ? String(ev.detail) : "WASM initialization aborted.";
			abortErr = new Error("Libcurl aborted: " + detail);
			if (abortReject) abortReject(abortErr);
		}
		document.addEventListener("libcurl_abort", onAbort, { once: true });
		try {
			var transportModule = await import("/libcurl/index.mjs" + cacheBust);
			var LibcurlClient = transportModule.default;
			if (typeof LibcurlClient !== "function") {
				throw new Error("Scramjet v2 libcurl transport did not load.");
			}
			var transport = new LibcurlClient({
				wisp: wispUrl,
				connections: [80, 32, 6]
			});
			if (abortErr) throw abortErr;
			if (typeof transport.init === "function") {
				var abortPromise = new Promise(function (_, reject) {
					abortReject = reject;
				});
				await Promise.race([transport.init(), abortPromise]);
			}
			return attachTransientRetry(transport);
		} finally {
			document.removeEventListener("libcurl_abort", onAbort);
		}
	}

	async function prepareLibcurlTransport(wispUrl, isRetry) {
		if (cachedTransport && cachedTransport.ready && cachedTransport.session) {
			return cachedTransport;
		}
		if (inFlightTransport && !isRetry) {
			return inFlightTransport;
		}
		if (isRetry) {
			libcurlGeneration += 1;
		}
		var cacheBust = libcurlGeneration > 0 ? ("?v=" + libcurlGeneration) : "";

		inFlightTransport = (async function () {
			try {
				var streamingTransport = await withTimeout(
					initStreamingLibcurl(wispUrl, cacheBust),
					22000,
					"Libcurl transport timed out while initializing."
				);
				cachedTransport = streamingTransport;
				return streamingTransport;
			} catch (streamErr) {
				console.warn("Streaming libcurl initialization fell back to bundled transport:", streamErr && streamErr.message ? streamErr.message : streamErr);
				libcurlGeneration += 1;
				var fallbackBust = "?v=" + libcurlGeneration;
				var bundledTransport = await withTimeout(
					initBundledLibcurl(wispUrl, fallbackBust),
					22000,
					"Libcurl transport timed out while initializing."
				);
				cachedTransport = bundledTransport;
				return bundledTransport;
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
		var scheme = location.protocol === "https:" ? "wss:" : "ws:";
		var wispUrl = scheme + "//" + location.host + "/server-response/stream/";

		preloadAsset("/libcurl-js/libcurl.wasm", "fetch", true);
		preloadAsset("/controller/controller.api.js", "script", false);
		preloadAsset("/libcurl-js/libcurl.mjs", "script", true);

		var results = await Promise.all([
			ensureServiceWorkerReady(isRetry),
			loadScramjetScripts(),
			prepareLibcurlTransport(wispUrl, isRetry)
		]);

		var serviceworker = results[0];
		var transport = results[2];

		var api = window.$scramjetController;
		if (!api || typeof api.Controller !== "function") {
			throw new Error("Scramjet v2 controller bundle did not load.");
		}

		controller = new api.Controller({
			serviceworker: serviceworker,
			transport: transport,
			config: {
				scramjetPath: "/scram/scramjet.js",
				wasmPath: "/scram/scramjet.wasm",
				injectPath: "/controller/controller.inject.js"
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
		await withTimeout(setupCore(isRetry), 42000, "Proxy engine startup timed out.");
	}

	function ensureReady() {
		if (readyFailed) {
			readyFailed = false;
			emitEngineState(null, null);
			ready = setup(true).then(function () {
				emitEngineState(true, null);
			}).catch(function (err) {
				readyFailed = true;
				emitEngineState(false, err);
				console.error("TSW Scramjet v2 retry failed:", err);
				throw err;
			});
			window.TSWEngine.ready = ready;
		}
		return ready;
	}

	var framesByContainer = new WeakMap();
	var activeFrame = null;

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
			var decoded = decodeURIComponent(encoded);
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

	var ready = setup(false).then(function () {
		emitEngineState(true, null);
	}).catch(function (err) {
		readyFailed = true;
		emitEngineState(false, err);
		console.error("TSW Scramjet v2 setup failed:", err);
		throw err;
	});

	window.TSWEngine = {
		ready: ready,
		ensureReady: ensureReady,
		setActiveContainer: function (container) {
			if (!container) return;
			var existing = framesByContainer.get(container);
			if (existing) activeFrame = existing;
		},
		open: function (url, container) {
			if (!controller) throw new Error("Scramjet v2 is not ready.");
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
