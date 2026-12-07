"use strict";

/*
 * TSW browser engine bridge for Scramjet v2.
 * Keeps the existing window.TSWEngine interface used by the TSW UI.
 */
(function () {
	var controller = null;
	var frame = null;
	var loadCb = null;
	var readyFailed = false;
	var keepaliveTimer = null;

	function loadScript(src) {
		return new Promise(function (resolve, reject) {
			var script = document.createElement("script");
			script.src = src;
			script.onload = resolve;
			script.onerror = function () {
				reject(new Error("Failed to load " + src));
			};
			document.head.appendChild(script);
		});
	}

	function waitForState(worker, msTimeout) {
		if (!worker || worker.state === "activated" || worker.state === "redundant") {
			return Promise.resolve();
		}
		return new Promise(function (resolve) {
			var timeout = setTimeout(done, msTimeout || 20000);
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
			}, msTimeout || 20000);
			function changed() {
				var active = navigator.serviceWorker.controller;
				var target = registration.active || desired;
				if (active && (active === target || active === desired)) {
					clearTimeout(timeout);
					navigator.serviceWorker.removeEventListener("controllerchange", changed);
					resolve(active);
				}
			}
			navigator.serviceWorker.addEventListener("controllerchange", changed);
		});
	}

	async function resolveActivatedWorker(registration) {
		for (var attempt = 0; attempt < 3; attempt++) {
			if (registration.installing) {
				await waitForState(registration.installing, 20000);
			}
			if (registration.waiting && registration.waiting.state !== "activated") {
				await waitForState(registration.waiting, 20000);
			}
			if (registration.active && registration.active.state !== "activated" && registration.active.state !== "redundant") {
				await waitForState(registration.active, 20000);
			}
			var readyReg = await Promise.race([
				navigator.serviceWorker.ready,
				new Promise(function (resolve) { setTimeout(function () { resolve(null); }, 4000); })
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
			await new Promise(function (resolve) { setTimeout(resolve, 250); });
		}
		return null;
	}

	async function setup() {
		if (typeof registerSW !== "function") {
			throw new Error("Service worker registration helper is missing.");
		}
		var registration = await registerSW();
		var serviceworker = await resolveActivatedWorker(registration);
		if (!serviceworker) {
			registration = await registerSW();
			serviceworker = await resolveActivatedWorker(registration);
		}
		if (!serviceworker || serviceworker.state !== "activated") {
			throw new Error("Scramjet service worker did not activate.");
		}
		if (navigator.serviceWorker.controller !== serviceworker) {
			var alreadyActivated = !registration.installing && !registration.waiting && serviceworker.state === "activated";
			serviceworker = await waitForController(registration, serviceworker, alreadyActivated ? 4000 : 20000);
		}

		// Scramjet v2 requires core, controller, then utils.
		await loadScript("/scram/scramjet.js");
		await loadScript("/controller/controller.api.js");
		await loadScript("/utils/scramjet-utils.js");

		var api = window.$scramjetController;
		if (!api || typeof api.Controller !== "function") {
			throw new Error("Scramjet v2 controller bundle did not load.");
		}
		var transportModule = await import("/libcurl/index.mjs");
		var LibcurlClient = transportModule.default;
		if (typeof LibcurlClient !== "function") {
			throw new Error("Scramjet v2 libcurl transport did not load.");
		}
		var scheme = location.protocol === "https:" ? "wss:" : "ws:";
		var transport = new LibcurlClient({
			wisp: scheme + "//" + location.host + "/server-response/stream/"
		});
		if (typeof transport.init === "function") {
			await transport.init();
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
		await controller.wait();

		// Keep the service worker alive; this is a message, not a network request.
		if (keepaliveTimer) clearInterval(keepaliveTimer);
		keepaliveTimer = setInterval(function () {
			navigator.serviceWorker.controller && navigator.serviceWorker.controller.postMessage("keepalive");
		}, 15000);
	}

	function ensureReady() {
		if (readyFailed) {
			readyFailed = false;
			ready = setup().catch(function (err) {
				readyFailed = true;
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
		Array.from(container.children).forEach(function (child) {
			if (!child.classList || !child.classList.contains("page-loading-overlay")) {
				child.remove();
			}
		});
	}

	var ready = setup().catch(function (err) {
		readyFailed = true;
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
