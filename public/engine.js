"use strict";
/*
  TSW v2 server response connection.
  Initializes the server response controller + transport bridge over /server-response/stream/.
  Defines window.TSWEngine, which index.html uses to switch the search bar on.
*/
(function () {
	if (
		typeof $scramjetLoadController !== "function" ||
		typeof BareMux === "undefined" ||
		typeof registerSW !== "function"
	) {
		console.error(
			"TSW v2: server response modules missing. Need /server-response/runtime.js, /server-response/bridge.js and register-sw.js before engine.js."
		);
		return;
	}

	var ResponseController = $scramjetLoadController().ScramjetController;
	var serverResponse = new ResponseController({
		prefix: "/response/",
		files: {
			wasm: "/server-response/runtime.wasm",
			all: "/server-response/runtime.js",
			sync: "/server-response/sync.js",
		},
	});
	var initDone = Promise.resolve(serverResponse.init());
	var responseBridge = new BareMux.BareMuxConnection("/server-response/bridge-worker.js");

	async function setup() {
		await registerSW();
		await navigator.serviceWorker.ready;
		await initDone;
		await serverResponse.init();
		var responseStreamUrl =
			(location.protocol === "https:" ? "wss" : "ws") +
			"://" +
			location.host +
			"/server-response/stream/";
		if ((await responseBridge.getTransport()) !== "/server-response/transport.mjs") {
			await responseBridge.setTransport("/server-response/transport.mjs", [
				{ websocket: responseStreamUrl },
			]);
		}
	}

	var ready = setup();
	ready.catch(function (err) {
		console.error("TSW v2 server response setup failed:", err);
	});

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
			var u = typeof serverResponse.decodeUrl === "function" ? serverResponse.decodeUrl(href) : "";
			if (typeof u === "string" && /^https?:/i.test(u) && u.indexOf(location.origin) !== 0) return u;
		} catch (e) {}
		return undefined;
	}

	window.TSWEngine = {
		ready: ready,
		open: function (url, container) {
			if (!frame || frame.frame.parentNode !== container) {
				container.innerHTML = "";
				frame = serverResponse.createFrame();
				frame.frame.id = "server-response-frame";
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
