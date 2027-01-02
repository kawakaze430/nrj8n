/* Only a public static offline shell is cached. Never cache authenticated HTML,
 * REST/API responses, workflows, credentials, or arbitrary assets. */
const scope = new URL(self.registration.scope);
const cacheName = 'nrj8n-public-offline-v1:' + scope.href;
const offlineUrl = new URL('nrj8n-offline.html', scope).href;
self.addEventListener('install', (event) => {
	event.waitUntil(
		(async () => {
			const response = await fetch(offlineUrl, {
				credentials: 'omit',
				cache: 'reload',
				redirect: 'error',
			});
			if (
				!response.ok ||
				response.url !== offlineUrl ||
				!(response.headers.get('content-type') || '').includes('text/html')
			)
				throw new Error('Offline shell unavailable.');
			const text = await response.clone().text();
			if (!text.includes('id="nrj8n-offline-shell"') || text.length > 32768)
				throw new Error('Unexpected offline shell.');
			await (await caches.open(cacheName)).put(offlineUrl, response);
		})(),
	);
});
self.addEventListener('activate', (event) => {
	event.waitUntil(
		(async () => {
			const old = await caches.keys();
			await Promise.all(
				old
					.filter(
						(name) =>
							name.startsWith('nrj8n-public-offline-') &&
							name.endsWith(':' + scope.href) &&
							name !== cacheName,
					)
					.map((name) => caches.delete(name)),
			);
			await self.clients.claim();
		})(),
	);
});
self.addEventListener('fetch', (event) => {
	const req = event.request,
		url = new URL(req.url);
	if (
		req.method !== 'GET' ||
		url.origin !== scope.origin ||
		!url.pathname.startsWith(scope.pathname)
	)
		return;
	if (url.href === offlineUrl) {
		event.respondWith(
			caches.open(cacheName).then(async (cache) => (await cache.match(offlineUrl)) || fetch(req)),
		);
		return;
	}
	const relative = url.pathname.slice(scope.pathname.length);
	if (
		req.mode !== 'navigate' ||
		!/^(?:$|(?:home|signin|signup|workflow|workflows|projects|settings|credentials)(?:\/|$))/.test(
			relative,
		)
	)
		return;
	event.respondWith(
		fetch(req).catch(
			async () =>
				(await (await caches.open(cacheName)).match(offlineUrl)) ||
				new Response('Offline', { status: 503, headers: { 'Content-Type': 'text/plain' } }),
		),
	);
});
self.addEventListener('push', (event) => {
	let data;
	try {
		data = event.data?.json();
	} catch {
		return;
	}
	if (
		!data ||
		Object.keys(data).sort().join(',') !== 'kind,notificationId' ||
		data.kind !== 'nrj8n-sync' ||
		typeof data.notificationId !== 'string' ||
		!/^[a-f0-9-]{36}$/.test(data.notificationId)
	)
		return;
	event.waitUntil(
		self.registration.showNotification('NRJ8N update available', {
			body: 'Open the editor to synchronize.',
			tag: data.notificationId,
			icon: new URL('nrj8n-offline-icon.svg', scope).href,
		}),
	);
});
self.addEventListener('notificationclick', (event) => {
	event.notification.close();
	event.waitUntil(
		(async () => {
			const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
			const editor = windows.find((client) => {
				const url = new URL(client.url);
				return url.origin === scope.origin && url.pathname.startsWith(scope.pathname);
			});
			if (editor) await editor.focus();
			else await self.clients.openWindow(scope.href);
		})(),
	);
});
