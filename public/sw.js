importScripts("/server-response/runtime.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const serverResponseWorker = new ScramjetServiceWorker();

async function handleServerResponse(event) {
	try {
		await serverResponseWorker.loadConfig();
		if (serverResponseWorker.config && serverResponseWorker.route(event)) {
			return await serverResponseWorker.fetch(event);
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
	event.respondWith(handleServerResponse(event));
});
