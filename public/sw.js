importScripts("/server-response/runtime.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const scramjet = new ScramjetServiceWorker();
let configLoadPromise = null;

function isAppNativeRequest(requestUrl) {
	try {
		const url = new URL(requestUrl);
		if (url.origin !== self.location.origin) return false;
		const p = url.pathname;
		return (
			p === "/" ||
			p.startsWith("/api/") ||
			p.startsWith("/server-response/") ||
			p.startsWith("/assets/") ||
			/^\/(?:index\.html|engine\.js|register-sw\.js|config\.js|search\.js|sw\.js|server-response-sw\.js|manifest\.webmanifest|ads\.txt|favicon\.ico|icon-\d+\.png|sj\.png|index\.css|404\.html|credits\.html|stock\.html|bg-video\.(?:mp4|webm))$/i.test(p)
		);
	} catch {
		return false;
	}
}

async function ensureConfig() {
	if (scramjet.config) return;
	if (!configLoadPromise) {
		configLoadPromise = scramjet.loadConfig().finally(() => {
			configLoadPromise = null;
		});
	}
	await configLoadPromise;
}

async function handleRequest(event) {
	try {
		await ensureConfig();
		if (scramjet.config && scramjet.route(event)) {
			return await scramjet.fetch(event);
		}
		return await fetch(event.request);
	} catch (error) {
		// Return a harmless empty image if a third-party artwork host is unavailable.
		if (event.request.destination === "image") return new Response(null, { status: 204 });
		return new Response("The requested resource could not be loaded.", {
			status: 502,
			headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
		});
	}
}

self.addEventListener("fetch", (event) => {
	if (isAppNativeRequest(event.request.url)) return;
	event.respondWith(handleRequest(event));
});
