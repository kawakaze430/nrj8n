import { renderCompiledLocale, validateCompiledLocale, type CompiledLocale } from 'n8n-workflow';
/** Loads an authorized compressed locale chunk. The expected digest must come
 * from the authenticated bundle endpoint, not from the compressed bytes. */
export async function loadTenantIcuBundle(encoded: string, expectedDigest: string) {
	if (
		typeof encoded !== 'string' ||
		encoded.length > 20480 ||
		!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) ||
		!/^[a-f0-9]{64}$/.test(expectedDigest)
	)
		throw Error('Invalid locale artifact.');
	const binary = atob(encoded);
	if (btoa(binary) !== encoded || binary.length >= 15360)
		throw Error('Invalid compressed locale length.');
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (v) =>
		v.toString(16).padStart(2, '0'),
	).join('');
	if (hash !== expectedDigest) throw Error('Locale artifact digest mismatch.');
	const reader = new Blob([bytes])
			.stream()
			.pipeThrough(new DecompressionStream('gzip'))
			.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		while (true) {
			const next = await reader.read();
			if (next.done) break;
			size += next.value.length;
			if (size > 524288) throw Error('Locale decompression limit.');
			chunks.push(next.value);
		}
	} finally {
		await reader.cancel().catch(() => {});
		reader.releaseLock();
	}
	const raw = new Uint8Array(size);
	let position = 0;
	for (const chunk of chunks) {
		raw.set(chunk, position);
		position += chunk.length;
	}
	const bundle = validateCompiledLocale(
		JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)),
	);
	return {
		bundle,
		render: (key: string, values: Record<string, unknown> = {}) =>
			renderCompiledLocale(bundle, key, values),
		// Scope direction to the authorized component rather than mutating every
		// editor instance or global locale unexpectedly. Render strings as text.
		applyDirection: (target: HTMLElement) => applyTenantIcuDirection(target, bundle),
	};
}
export function applyTenantIcuDirection(target: HTMLElement, bundle: CompiledLocale) {
	target.setAttribute('lang', bundle.locale);
	target.setAttribute('dir', bundle.direction);
}
