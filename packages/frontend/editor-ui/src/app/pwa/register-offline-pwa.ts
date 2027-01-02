/** Public static offline shell only. Existing unrelated service workers are preserved. */
export async function registerOfflinePwa(basePath: string) {
	if (basePath === '//') basePath = '/';
	if (
		!window.isSecureContext ||
		!('serviceWorker' in navigator) ||
		typeof basePath !== 'string' ||
		!basePath.startsWith('/') ||
		!basePath.endsWith('/') ||
		basePath.includes('//') ||
		!/^\/[A-Za-z0-9/_-]*$/.test(basePath)
	)
		return null;
	const scope = new URL(basePath, window.location.origin),
		script = new URL('nrj8n-sw.js', scope);
	if (!document.querySelector('link[rel="manifest"]')) {
		const link = document.createElement('link');
		link.rel = 'manifest';
		link.href = new URL('nrj8n.webmanifest', scope).href;
		document.head.append(link);
	}
	const existing = await navigator.serviceWorker.getRegistration(scope.href);
	if (
		existing &&
		[existing.active, existing.waiting, existing.installing].some(
			(w) => w && w.scriptURL !== script.href,
		)
	)
		return null;
	return await navigator.serviceWorker.register(script.href, { scope: scope.pathname });
}
/** Call only from an explicitly chosen alert-enable action, never on mount.
 * The authenticated native subscription owner must validate the result. */
export async function subscribeOfflineAlerts(
	registration: ServiceWorkerRegistration,
	applicationServerKey: Uint8Array<ArrayBuffer>,
) {
	if (
		!('Notification' in window) ||
		!('PushManager' in window) ||
		applicationServerKey.length !== 65
	)
		throw Error('Browser Web Push unavailable.');
	const permission = await Notification.requestPermission();
	if (permission !== 'granted') return null;
	const current = await registration.pushManager.getSubscription();
	if (current) return current.toJSON();
	return (
		await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey })
	).toJSON();
}
