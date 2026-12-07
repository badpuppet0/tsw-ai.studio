importScripts("/server-response/runtime.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const serverResponseWorker = new ScramjetServiceWorker();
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

async function ensureWorkerConfig() {
	if (serverResponseWorker.config) return;
	if (!configLoadPromise) {
		configLoadPromise = serverResponseWorker.loadConfig().finally(() => {
			configLoadPromise = null;
		});
	}
	await configLoadPromise;
}

async function handleServerResponse(event) {
	await ensureWorkerConfig();
	if (serverResponseWorker.config && serverResponseWorker.route(event)) {
		return serverResponseWorker.fetch(event);
	}
	return fetch(event.request);
}

self.addEventListener("fetch", (event) => {
	if (isAppNativeRequest(event.request.url)) return;
	event.respondWith(handleServerResponse(event));
});
