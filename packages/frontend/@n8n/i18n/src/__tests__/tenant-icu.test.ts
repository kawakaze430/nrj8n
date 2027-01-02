import { describe, expect, it, vi, afterEach } from 'vitest';
import { Blob as NodeBlob } from 'node:buffer';
import { webcrypto, createHash } from 'node:crypto';
import { DecompressionStream as NodeDecompressionStream } from 'node:stream/web';
import { gzipSync } from 'node:zlib';
import { parseIcuMessage, type CompiledLocale } from 'n8n-workflow';
import { loadTenantIcuBundle } from '../tenant-icu';
describe('tenant ICU browser gzip, integrity and scoped RTL', () => {
	afterEach(() => vi.unstubAllGlobals());
	it('verifies actual gzip/hash, renders plain localized values and applies direction to only the supplied component', async () => {
		vi.stubGlobal('crypto', webcrypto);
		vi.stubGlobal('Blob', NodeBlob);
		vi.stubGlobal('DecompressionStream', NodeDecompressionStream);
		const bundle: CompiledLocale = {
			version: 1,
			locale: 'ar-EG',
			baseLocale: 'en-US',
			direction: 'rtl',
			baseRevision: 'a'.repeat(40),
			messages: {
				hello: { effectiveLocale: 'ar-EG', ast: parseIcuMessage('مرحبا {name}') },
				fallback: { effectiveLocale: 'en-US', ast: parseIcuMessage('Fallback') },
			},
		};
		const bytes = gzipSync(Buffer.from(JSON.stringify(bundle))),
			encoded = bytes.toString('base64'),
			digest = createHash('sha256').update(bytes).digest('hex');
		const ui = await loadTenantIcuBundle(encoded, digest);
		expect(ui.render('hello', { name: 'A' })).toEqual({
			text: 'مرحبا A',
			locale: 'ar-EG',
			direction: 'rtl',
		});
		expect(ui.render('fallback').direction).toBe('ltr');
		const target = document.createElement('div'),
			sibling = document.createElement('div');
		ui.applyDirection(target);
		expect(target.getAttribute('dir')).toBe('rtl');
		expect(target.getAttribute('lang')).toBe('ar-EG');
		expect(sibling.getAttribute('dir')).toBeNull();
		await expect(loadTenantIcuBundle(encoded, '0'.repeat(64))).rejects.toThrow('digest');
	});
});
