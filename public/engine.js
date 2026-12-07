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

	function waitForState(worker) {
		if (!worker || worker.state === "activated" || worker.state === "redundant") {
			return Promise.resolve();
		}
		return new Promise(function (resolve) {
			var timeout = setTimeout(resolve, 20000);
			worker.addEventListener("statechange", function () {
				if (worker.state === "activated" || worker.state === "redundant") {
					clearTimeout(timeout);
					resolve();
				}
			});
		});
	}

	function waitForController(registration) {
		if (navigator.serviceWorker.controller === registration.active) {
			return Promise.resolve(registration.active);
		}
		return new Promise(function (resolve, reject) {
			var timeout = setTimeout(function () {
				navigator.serviceWorker.removeEventListener("controllerchange", changed);
				reject(new Error("Scramjet service worker did not take control."));
			}, 20000);
			function changed() {
				var active = navigator.serviceWorker.controller;
				if (active && active === registration.active) {
					clearTimeout(timeout);
					navigator.serviceWorker.removeEventListener("controllerchange", changed);
					resolve(active);
				}
			}
			navigator.serviceWorker.addEventListener("controllerchange", changed);
		});
	}

	async function setup() {
		if (typeof registerSW !== "function") {
			throw new Error("Service worker registration helper is missing.");
		}
		var registration = await registerSW();
		await navigator.serviceWorker.ready;

		// Force a version check so an existing v1 worker is replaced by the v2 worker.
		await registration.update();
		if (registration.installing) {
			await waitForState(registration.installing);
		}
		if (registration.waiting && registration.waiting.state !== "activated") {
			await waitForState(registration.waiting);
		}
		var serviceworker = registration.active;
		if (!serviceworker || serviceworker.state !== "activated") {
			if (registration.installing) await waitForState(registration.installing);
			serviceworker = registration.active;
		}
		if (!serviceworker || serviceworker.state !== "activated") {
			throw new Error("Scramjet service worker did not activate.");
		}
		if (navigator.serviceWorker.controller !== serviceworker) {
			serviceworker = await waitForController(registration);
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

	function currentUrl() {
		try {
			if (!frame || !frame.element || !frame.prefix) return undefined;
			var href = frame.element.contentWindow.location.href;
			var current = new URL(href);
			var prefixPath = new URL(frame.prefix, location.origin).pathname;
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
			return frame && frame.element && frame.element.contentWindow;
		} catch (e) {
			return null;
		}
	}

	var ready = setup().catch(function (err) {
		readyFailed = true;
		console.error("TSW Scramjet v2 setup failed:", err);
		throw err;
	});

	window.TSWEngine = {
		ready: ready,
		ensureReady: ensureReady,
		open: function (url, container) {
			if (!controller) throw new Error("Scramjet v2 is not ready.");
			if (!frame || frame.element.parentNode !== container) {
				container.innerHTML = "";
				var iframe = document.createElement("iframe");
				iframe.id = "sj-frame";
				frame = controller.createFrame(iframe);
				frame.element.addEventListener("load", function () {
					if (loadCb) loadCb(currentUrl());
				});
				container.appendChild(frame.element);
			}
			frame.go(url);
			return frame;
		},
		back: function () {
			if (frame && typeof frame.back === "function") return frame.back();
			var w = win();
			if (w) w.history.back();
		},
		forward: function () {
			if (frame && typeof frame.forward === "function") return frame.forward();
			var w = win();
			if (w) w.history.forward();
		},
		reload: function () {
			if (frame && typeof frame.reload === "function") return frame.reload();
			var w = win();
			if (w) w.location.reload();
		},
		onload: function (cb) {
			loadCb = cb;
		}
	};
})();
