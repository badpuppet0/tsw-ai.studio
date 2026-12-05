importScripts("/server-response/runtime.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const serverResponseWorker = new ScramjetServiceWorker();

async function handleServerResponse(event) {
	await serverResponseWorker.loadConfig();
	if (serverResponseWorker.config && serverResponseWorker.route(event)) {
		return serverResponseWorker.fetch(event);
	}
	return fetch(event.request);
}

self.addEventListener("fetch", (event) => {
	event.respondWith(handleServerResponse(event));
});
