import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import { PdfExportError } from './r03-f24-pdf-export';

export const R01_RENDER_CONTRACT = 'contracts.pdf.render.http.v1';
export const R01_VALIDATE_CONTRACT = 'contracts.pdf.validate.http.v1';
export const R01_ARTIFACT_MAX_BYTES = 16 * 1024 * 1024;
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Id = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/);
const Profile = z.enum(['PDF/A-2b', 'PDF/A-3b', 'PDF-1.7']);
const Renderer = z.enum(['chromium', 'libreoffice']);
const Endpoint = z
	.string()
	.max(1024)
	.refine((value) => {
		try {
			const url = new URL(value);
			return (
				url.protocol === 'https:' &&
				url.username.length === 0 &&
				url.password.length === 0 &&
				url.search.length === 0 &&
				url.hash.length === 0
			);
		} catch {
			return false;
		}
	});
const Provider = z
	.object({
		url: Endpoint,
		tokenEnv: z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
		publicKeyPem: z.string().min(1).max(512),
	})
	.strict();
const Config = z
	.object({
		version: z.literal(1),
		renderer: Provider,
		validator: Provider,
		bindings: z
			.array(z.object({ tenantId: Id, workerActorId: Id }).strict())
			.min(1)
			.max(200),
	})
	.strict();
const RenderRequest = z
	.object({
		contract: z.literal(R01_RENDER_CONTRACT),
		schemaVersion: z.literal(1),
		tenantId: Id,
		jobId: z.string().uuid(),
		sourceDigestSha256: Digest,
		profile: Profile,
		renderer: Renderer,
		slaBudgetMs: z.number().int().min(50).max(900),
		canonicalHtml: z.string().min(1).max(250000),
	})
	.strict();
export type R01RenderRequest = z.infer<typeof RenderRequest>;
const ArtifactMeta = z.object({
	tenantId: Id,
	jobId: z.string().uuid(),
	sourceDigestSha256: Digest,
	profile: Profile,
	renderer: Renderer,
	slaBudgetMs: z.number().int().min(50).max(900),
	artifactChecksumSha256: Digest,
	byteLength: z.number().int().min(16).max(R01_ARTIFACT_MAX_BYTES),
	expiresAtMs: z.number().int().positive(),
});
const RenderBody = ArtifactMeta.extend({
	contract: z.literal(R01_RENDER_CONTRACT),
	schemaVersion: z.literal(1),
	artifactRef: z.string().regex(/^[A-Za-z0-9_.:/-]{1,512}$/),
}).strict();
const ValidationBody = ArtifactMeta.extend({
	contract: z.literal(R01_VALIDATE_CONTRACT),
	schemaVersion: z.literal(1),
	conformant: z.literal(true),
	validator: Id,
	validatorVersion: Id,
}).strict();
const Signature = z.string().regex(/^[a-f0-9]{128}$/);
const RenderWire = z
	.object({
		body: RenderBody,
		signatureHex: Signature,
		pdfBase64: z
			.string()
			.min(1)
			.max(Math.ceil(R01_ARTIFACT_MAX_BYTES / 3) * 4),
	})
	.strict();
const ValidationWire = z.object({ body: ValidationBody, signatureHex: Signature }).strict();
export type R01ArtifactEvidence = {
	render: { body: z.infer<typeof RenderBody>; signatureHex: string };
	validation: z.infer<typeof ValidationWire>;
};
export type R01RenderedArtifact = {
	pdfBytes: Buffer;
	artifactRef: string;
	evidence: R01ArtifactEvidence;
	latencyMs: number;
};
const unavailable = () =>
	new PdfExportError(503, 'R01_UNAVAILABLE', 'R01 render or validation unavailable.');
const invalid = () =>
	new PdfExportError(502, 'R01_EVIDENCE_INVALID', 'R01 artifact evidence invalid.');
const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');

async function boundedJson(response: Response, maximum: number) {
	if (!response.ok || !response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			size += item.value.byteLength;
			if (size > maximum) {
				await reader.cancel();
				throw invalid();
			}
			chunks.push(item.value);
		}
		return JSON.parse(
			new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks)),
		) as unknown;
	} finally {
		reader.releaseLock();
	}
}
function signed(body: object, signature: string, key: KeyObject, domain: string) {
	return verify(
		null,
		Buffer.from(canonicalNrj8nJson([domain, body])),
		key,
		Buffer.from(signature, 'hex'),
	);
}
function matches(request: R01RenderRequest, body: z.infer<typeof ArtifactMeta>, bytes: Buffer) {
	return (
		body.tenantId === request.tenantId &&
		body.jobId === request.jobId &&
		body.sourceDigestSha256 === request.sourceDigestSha256 &&
		body.renderer === request.renderer &&
		body.profile === request.profile &&
		body.slaBudgetMs === request.slaBudgetMs &&
		body.byteLength === bytes.byteLength &&
		body.artifactChecksumSha256 === digest(bytes) &&
		body.expiresAtMs > Date.now() &&
		body.expiresAtMs <= Date.now() + 300000
	);
}
function decodePdf(base64: string) {
	const bytes = Buffer.from(base64, 'base64');
	if (
		bytes.toString('base64') !== base64 ||
		bytes.length < 16 ||
		bytes.length > R01_ARTIFACT_MAX_BYTES ||
		!bytes.subarray(0, 5).equals(Buffer.from('%PDF-')) ||
		!bytes.subarray(Math.max(0, bytes.length - 1024)).includes(Buffer.from('%%EOF'))
	)
		throw invalid();
	return bytes;
}

/** Deployment-controlled thin HTTP adapter; no alternate renderer, no caller
 * supplied URLs, and no PDF/A claim from a header or renderer self-attestation. */
export class ConfiguredR01PdfRenderer {
	private readonly config: z.infer<typeof Config>;
	private readonly renderKey: KeyObject;
	private readonly validationKey: KeyObject;
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (Buffer.byteLength(raw, 'utf8') > 65536) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		if (
			!this.config.renderer.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----') ||
			!this.config.validator.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')
		)
			throw unavailable();
		this.renderKey = createPublicKey(this.config.renderer.publicKeyPem);
		this.validationKey = createPublicKey(this.config.validator.publicKeyPem);
		if (
			this.renderKey.asymmetricKeyType !== 'ed25519' ||
			this.validationKey.asymmetricKeyType !== 'ed25519' ||
			this.renderKey.equals(this.validationKey) ||
			this.config.renderer.url === this.config.validator.url ||
			new Set(this.config.bindings.map((b) => b.tenantId)).size !== this.config.bindings.length
		)
			throw unavailable();
	}
	workers() {
		return this.config.bindings.map((b) => ({ tenantId: b.tenantId, actorId: b.workerActorId }));
	}
	private async post(
		target: z.infer<typeof Provider>,
		key: string,
		request: unknown,
		maximum: number,
	) {
		const token = this.secret(target.tokenEnv);
		if (!token || !/^[!-~]{16,8192}$/.test(token)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), 15000);
		try {
			const response = await this.transport(target.url, {
				method: 'POST',
				redirect: 'error',
				signal: ctrl.signal,
				headers: {
					Authorization: 'Bearer ' + token,
					'Idempotency-Key': key,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson(request),
			});
			return await boundedJson(response, maximum);
		} catch {
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async render(raw: R01RenderRequest): Promise<R01RenderedArtifact> {
		const request = RenderRequest.parse(raw);
		if (!this.config.bindings.some((b) => b.tenantId === request.tenantId)) throw unavailable();
		const key = 'r01-render:' + request.jobId + ':' + request.sourceDigestSha256;
		const start = Date.now();
		const result = RenderWire.parse(
			await this.post(
				this.config.renderer,
				key,
				request,
				Math.ceil(R01_ARTIFACT_MAX_BYTES / 3) * 4 + 16384,
			),
		);
		const latencyMs = Math.max(0, Date.now() - start);
		const pdfBytes = decodePdf(result.pdfBase64);
		if (
			!matches(request, result.body, pdfBytes) ||
			!signed(result.body, result.signatureHex, this.renderKey, 'nrj8n-r01-render-v1')
		)
			throw invalid();
		const validation = ValidationWire.parse(
			await this.post(
				this.config.validator,
				key + ':validate',
				{
					contract: R01_VALIDATE_CONTRACT,
					schemaVersion: 1,
					tenantId: request.tenantId,
					jobId: request.jobId,
					sourceDigestSha256: request.sourceDigestSha256,
					profile: request.profile,
					renderer: request.renderer,
					slaBudgetMs: request.slaBudgetMs,
					artifactChecksumSha256: result.body.artifactChecksumSha256,
					byteLength: result.body.byteLength,
					pdfBase64: result.pdfBase64,
				},
				16384,
			),
		);
		if (
			!matches(request, validation.body, pdfBytes) ||
			!signed(validation.body, validation.signatureHex, this.validationKey, 'nrj8n-r01-validate-v1')
		)
			throw invalid();
		return {
			pdfBytes,
			artifactRef: result.body.artifactRef,
			latencyMs,
			evidence: { render: { body: result.body, signatureHex: result.signatureHex }, validation },
		};
	}
}
