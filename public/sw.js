importScripts("/scram/scramjet.all.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const scramjet = new ScramjetServiceWorker();

async function handleRequest(event) {
	try {
		await scramjet.loadConfig();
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
	event.respondWith(handleServerResponse(event));
});
