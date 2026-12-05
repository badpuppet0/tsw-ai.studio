"use strict";
/*
  TSW v2 engine connection.
  Initializes the server response runtime + bridge with transport over /server-response/stream/.
  Defines window.TSWEngine, which index.html uses to switch the search bar on.
*/
(function () {
	if (
		typeof $scramjetLoadController !== "function" ||
		typeof BareMux === "undefined" ||
		typeof registerSW !== "function"
	) {
		console.error(
			"TSW v2: engine scripts missing. Need /server-response/runtime.js, /server-response/bridge.js and register-sw.js before engine.js."
		);
		return;
	}

	var ScramjetController = $scramjetLoadController().ScramjetController;
	var scramjet = new ScramjetController({
		files: {
			wasm: "/server-response/runtime.wasm",
			all: "/server-response/runtime.js",
			sync: "/server-response/sync.js",
		},
	});
	var initDone = Promise.resolve(scramjet.init());
	var connection = new BareMux.BareMuxConnection("/server-response/bridge-worker.js");

	async function setup() {
		await registerSW();
		await navigator.serviceWorker.ready;
		await initDone;
		var streamUrl =
			(location.protocol === "https:" ? "wss" : "ws") +
			"://" +
			location.host +
			"/server-response/stream/";
		if ((await connection.getTransport()) !== "/server-response/transport.mjs") {
			await connection.setTransport("/server-response/transport.mjs", [
				{ websocket: streamUrl },
			]);
		}
	}

	var readyFailed = false;
	var ready = setup().catch(function (err) {
		readyFailed = true;
		console.error("TSW v2 setup failed:", err);
		throw err;
	});

	function ensureReady() {
		if (readyFailed) {
			readyFailed = false;
			ready = setup().catch(function (err) {
				readyFailed = true;
				console.error("TSW v2 retry setup failed:", err);
				throw err;
			});
			window.TSWEngine.ready = ready;
		}
		return ready;
	}

	var frame = null;
	var loadCb = null;

	function win() {
		try {
			return frame && frame.frame.contentWindow;
		} catch (e) {
			return null;
		}
	}

	function currentUrl() {
		try {
			var href = frame.frame.contentWindow.location.href;
			var u = typeof scramjet.decodeUrl === "function" ? scramjet.decodeUrl(href) : "";
			if (typeof u === "string" && /^https?:/i.test(u) && u.indexOf(location.origin) !== 0) return u;
		} catch (e) {}
		return undefined;
	}

	window.TSWEngine = {
		ready: ready,
		ensureReady: ensureReady,
		open: function (url, container) {
			if (!frame || frame.frame.parentNode !== container) {
				container.innerHTML = "";
				frame = scramjet.createFrame();
				frame.frame.id = "sj-frame";
				frame.frame.addEventListener("load", function () {
					if (loadCb) loadCb(currentUrl());
				});
				container.appendChild(frame.frame);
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
		},
	};
})();
