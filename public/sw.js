importScripts("/controller/controller.sw.js");

self.addEventListener("fetch", (event) => {
	try {
		if (new URL(event.request.url).origin !== self.location.origin) return;
	} catch {
		return;
	}
	if (self.$scramjetController && self.$scramjetController.shouldRoute(event)) {
		event.respondWith(self.$scramjetController.route(event));
	}
});

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
	event.waitUntil(self.clients.claim());
});
self.addEventListener("message", (event) => {
	if (!event.data) return;
	if (event.data === "SKIP_WAITING" || event.data.$tsw$skipWaiting) {
		self.skipWaiting();
	}
	if (event.data === "claim" || event.data.$tsw$claim) {
		event.waitUntil(self.clients.claim());
	}
});
