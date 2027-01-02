import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import { validateGitOpsWorkflow } from './r03-f53-artifact-codec';
import {
	GitHubAppGitOpsAdapter,
	GitProviderProfileSchema,
	type GitProviderProfile,
	type GitReviewEvidence,
} from './r03-f53-github-app';
import {
	GitOpsWorkflowError,
	type GitOpsAuthority,
	type GitOpsAction,
	type CanonicalRevision,
} from './r03-f53-gitops-workflow';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/),
	Time = z.number().int().positive(),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
const Url = z
	.string()
	.max(1024)
	.refine((s) => {
		try {
			const u = new URL(s);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const Key = z
	.object({ keyId: Digest, pem: z.string().min(40).max(512), expiresAtMs: Time })
	.strict();
const Config = z
	.object({
		canonicalBase: Url,
		canonicalCredentialEnv: Env,
		revisionKeys: z.array(Key).min(1).max(20),
		bridgeKeys: z.array(Key).min(1).max(20),
		profiles: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						workflowId: Ref,
						profileRef: Ref,
						actorId: Ref,
						githubInstallationTokenEnv: Env,
						profile: GitProviderProfileSchema,
					})
					.strict(),
			)
			.max(200),
		grants: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						workflowId: Ref,
						actorId: Ref,
						actions: z
							.array(z.enum(['preview', 'read', 'import', 'promote', 'worker']))
							.min(1)
							.max(5),
					})
					.strict(),
			)
			.max(1000),
	})
	.strict();
const Manifest = z
	.object({
		tenantId: Ref,
		createdBy: Ref,
		workflowId: Ref,
		branch: Ref,
		semver: Ref,
		parentDigest: Digest,
		contentDigest: Digest,
		policyEvidenceDigest: Digest,
		keyId: Digest,
	})
	.strict();
const Revision = z
	.object({
		revisionId: Ref,
		revisionDigest: Digest,
		manifest: Manifest,
		commitSignatureHex: Sig,
		definition: z.unknown(),
	})
	.strict();
const ExportDecision = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				actorId: Ref,
				workspaceId: Ref,
				workflowId: Ref,
				revisionDigest: Digest,
				contentDigest: Digest,
				repository: z.string().max(201),
				artifactPath: z.string().max(256),
				allowed: z.boolean(),
				expiresAtMs: Time,
				keyId: Digest,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const PromotionReceipt = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				actorId: Ref,
				workspaceId: Ref,
				workflowId: Ref,
				operationRef: Ref,
				requestDigest: Digest,
				promotionId: Ref,
				revisionDigest: Digest,
				status: z.literal('queued'),
				keyId: Digest,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const ImportReceipt = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				actorId: Ref,
				workspaceId: Ref,
				workflowId: Ref,
				operationRef: Ref,
				requestDigest: Digest,
				revisionId: Ref,
				revisionDigest: Digest,
				contentDigest: Digest,
				status: z.literal('revision-registered'),
				keyId: Digest,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
type P = { tenantId: string; actorId: string };
type S = { workspaceId: string; workflowId: string };
const digest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const unavailable = () =>
	new GitOpsWorkflowError(
		503,
		'GITOPS_CANONICAL_UNAVAILABLE',
		'Native F05 canonical bridge unavailable.',
	);
const invalid = () =>
	new GitOpsWorkflowError(
		403,
		'GITOPS_CANONICAL_PROOF_INVALID',
		'Native canonical bridge evidence invalid.',
	);
/** Thin client of F05, not a second canonical revision store. The deployment
 * must expose its verified registry through this explicitly versioned bridge. */
export class ConfiguredGitOpsAuthority implements GitOpsAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly revisionKeys = new Map<string, KeyObject>();
	private readonly bridgeKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readSecret: (name: string) => string | undefined,
		private readonly nativeAuthorize: (p: P, s: S, action: GitOpsAction) => Promise<boolean>,
		private readonly fetcher: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024)
			throw Error('GitOps deployment authority unavailable.');
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const add = (map: Map<string, KeyObject>, keys: Array<z.infer<typeof Key>>) => {
			for (const x of keys) {
				if (map.has(x.keyId) || !x.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw Error('Ambiguous canonical key.');
				const key = createPublicKey(x.pem);
				if (
					key.type !== 'public' ||
					key.asymmetricKeyType !== 'ed25519' ||
					createHash('sha256')
						.update(key.export({ type: 'spki', format: 'der' }))
						.digest('hex') !== x.keyId
				)
					throw Error('Canonical trusted key identifier mismatch.');
				map.set(x.keyId, key);
			}
		};
		add(this.revisionKeys, this.config.revisionKeys);
		add(this.bridgeKeys, this.config.bridgeKeys);
		if ([...this.bridgeKeys.keys()].some((id) => this.revisionKeys.has(id)))
			throw Error('Revision and bridge trust keys must be distinct.');
		const identities = this.config.profiles.map((x) =>
			digest([x.tenantId, x.workspaceId, x.workflowId, x.actorId, x.profileRef]),
		);
		if (new Set(identities).size !== identities.length)
			throw Error('Duplicate GitOps native profile.');
	}
	async authorize(p: P, s: S, action: GitOpsAction) {
		return (
			this.config.grants.some(
				(g) =>
					g.tenantId === p.tenantId &&
					g.actorId === p.actorId &&
					g.workspaceId === s.workspaceId &&
					g.workflowId === s.workflowId &&
					g.actions.includes(action),
			) && (await this.nativeAuthorize(p, s, action))
		);
	}
	async canWork(p: P) {
		for (const g of this.config.grants) {
			if (
				g.tenantId === p.tenantId &&
				g.workspaceId === p.tenantId &&
				g.actorId === p.actorId &&
				g.actions.includes('worker') &&
				(await this.nativeAuthorize(
					p,
					{ workspaceId: g.workspaceId, workflowId: g.workflowId },
					'worker',
				))
			)
				return true;
		}
		return false;
	}
	async resolveProfile(p: P, s: S, profileRef: string) {
		return await Promise.resolve(
			this.config.profiles.find(
				(x) =>
					x.tenantId === p.tenantId &&
					x.actorId === p.actorId &&
					x.workspaceId === s.workspaceId &&
					x.workflowId === s.workflowId &&
					x.profileRef === profileRef,
			)?.profile ?? null,
		);
	}
	async provider(p: P, s: S, profile: GitProviderProfile) {
		const entry = this.config.profiles.find(
			(x) =>
				x.tenantId === p.tenantId &&
				x.actorId === p.actorId &&
				x.workspaceId === s.workspaceId &&
				x.workflowId === s.workflowId &&
				digest(x.profile) === digest(profile),
		);
		return await Promise.resolve(
			entry
				? new GitHubAppGitOpsAdapter(
						profile,
						async () =>
							await Promise.resolve(this.readSecret(entry.githubInstallationTokenEnv) ?? null),
						this.fetcher,
					)
				: null,
		);
	}
	private async request(
		action: 'revision/read' | 'export/authorize' | 'promotion/queue' | 'revision/import',
		body: unknown,
	) {
		const token = this.readSecret(this.config.canonicalCredentialEnv);
		if (
			!token ||
			token.length > 8192 ||
			Array.from(token).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw unavailable();
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 15000);
		try {
			const response = await this.fetcher(
				this.config.canonicalBase.replace(/\/$/, '') + '/' + action,
				{
					method: 'POST',
					headers: {
						'Cache-Control': 'no-store',
						Authorization: 'Bearer ' + token,
						'Content-Type': 'application/json',
						Accept: 'application/json',
					},
					body: JSON.stringify(body),
					redirect: 'error',
					signal: controller.signal,
				},
			);
			if (response.status === 403 || response.status === 404) {
				await response.body?.cancel();
				return null;
			}
			if (!response.ok || !response.body) throw unavailable();
			const reader = response.body.getReader(),
				chunks: Uint8Array[] = [];
			let bytes = 0;
			try {
				for (;;) {
					const item = await reader.read();
					if (item.done) break;
					bytes += item.value.byteLength;
					if (bytes > 1024 * 1024) {
						await reader.cancel();
						throw unavailable();
					}
					chunks.push(item.value);
				}
			} finally {
				reader.releaseLock();
			}
			return JSON.parse(
				new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
			) as unknown;
		} catch (e) {
			if (e instanceof GitOpsWorkflowError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	private bridgeVerify(
		p: P,
		s: S,
		purpose: string,
		body: {
			tenantId: string;
			actorId: string;
			workspaceId: string;
			workflowId: string;
			keyId: string;
		},
		signature: string,
	) {
		const key = this.bridgeKeys.get(body.keyId),
			record = this.config.bridgeKeys.find((k) => k.keyId === body.keyId);
		if (
			body.tenantId !== p.tenantId ||
			body.actorId !== p.actorId ||
			body.workspaceId !== s.workspaceId ||
			body.workflowId !== s.workflowId ||
			!key ||
			!record ||
			record.expiresAtMs <= Date.now() ||
			!verify(
				null,
				Buffer.from(canonicalNrj8nJson([purpose, body])),
				key,
				Buffer.from(signature, 'hex'),
			)
		)
			throw invalid();
	}
	async readCanonicalRevision(
		p: P,
		s: S,
		revisionDigest: string,
	): Promise<CanonicalRevision | null> {
		const value = await this.request('revision/read', { principal: p, scope: s, revisionDigest });
		if (value === null) return null;
		const r = Revision.parse(value),
			m = r.manifest,
			key = this.revisionKeys.get(m.keyId),
			record = this.config.revisionKeys.find((k) => k.keyId === m.keyId),
			content = validateGitOpsWorkflow(r.definition);
		const material = Buffer.from(
			JSON.stringify([
				'nrj8n-gitops-ed25519-v1',
				m.tenantId,
				m.createdBy,
				m.workflowId,
				m.branch,
				m.semver,
				m.parentDigest,
				m.contentDigest,
				m.policyEvidenceDigest,
				m.keyId,
			]),
			'utf8',
		);
		if (
			m.tenantId !== p.tenantId ||
			m.workflowId !== s.workflowId ||
			r.revisionDigest !== revisionDigest ||
			createHash('sha256').update(material).digest('hex') !== revisionDigest ||
			content.contentDigest !== m.contentDigest ||
			!key ||
			!record ||
			record.expiresAtMs <= Date.now() ||
			!verify(null, material, key, Buffer.from(r.commitSignatureHex, 'hex'))
		)
			throw invalid();
		return {
			revisionId: r.revisionId,
			revisionDigest: r.revisionDigest,
			contentDigest: m.contentDigest,
			definition: content.definition,
		};
	}
	async authorizeExport(p: P, s: S, profile: GitProviderProfile, revision: CanonicalRevision) {
		const raw = await this.request('export/authorize', {
			principal: p,
			scope: s,
			repository: profile.repository,
			artifactPath: profile.artifactPath,
			revisionDigest: revision.revisionDigest,
			contentDigest: revision.contentDigest,
		});
		if (raw === null) return false;
		const result = ExportDecision.parse(raw);
		this.bridgeVerify(p, s, 'f53-export-decision-v1', result.body, result.signature);
		const b = result.body;
		return (
			Object.is(b.allowed, true) &&
			b.revisionDigest === revision.revisionDigest &&
			b.contentDigest === revision.contentDigest &&
			b.repository === profile.repository &&
			b.artifactPath === profile.artifactPath &&
			b.expiresAtMs > Date.now() &&
			b.expiresAtMs <= Date.now() + 300000
		);
	}
	async queueCanonicalPromotion(
		p: P,
		s: S,
		request: {
			operationRef: string;
			revisionId: string;
			revisionDigest: string;
			expectedActiveDigest: string | null;
			reviewDigest: string;
			review: GitReviewEvidence;
		},
	) {
		const raw = await this.request('promotion/queue', { principal: p, scope: s, request });
		if (raw === null) throw invalid();
		const value = PromotionReceipt.parse(raw);
		this.bridgeVerify(p, s, 'f53-canonical-promotion-v1', value.body, value.signature);
		const b = value.body,
			requestDigest = digest({
				operationRef: request.operationRef,
				revisionId: request.revisionId,
				revisionDigest: request.revisionDigest,
				expectedActiveDigest: request.expectedActiveDigest,
				reviewDigest: request.reviewDigest,
			});
		if (
			b.operationRef !== request.operationRef ||
			b.requestDigest !== requestDigest ||
			b.revisionDigest !== request.revisionDigest
		)
			throw invalid();
		return { promotionId: b.promotionId, revisionDigest: b.revisionDigest, status: b.status };
	}
	async registerCanonicalImport(
		p: P,
		s: S,
		request: Parameters<GitOpsAuthority['registerCanonicalImport']>[2],
	) {
		const raw = await this.request('revision/import', { principal: p, scope: s, request });
		if (raw === null) throw invalid();
		const value = ImportReceipt.parse(raw);
		this.bridgeVerify(p, s, 'f53-canonical-import-v1', value.body, value.signature);
		const b = value.body;
		const requestDigest = digest({
			operationRef: request.operationRef,
			parentRevisionDigest: request.parentRevisionDigest,
			sourceCommit: request.sourceCommit,
			artifactDigest: request.artifactDigest,
			contentDigest: request.contentDigest,
		});
		if (
			b.operationRef !== request.operationRef ||
			b.requestDigest !== requestDigest ||
			b.contentDigest !== request.contentDigest
		)
			throw invalid();
		return {
			revisionId: b.revisionId,
			revisionDigest: b.revisionDigest,
			contentDigest: b.contentDigest,
			status: b.status,
		};
	}
}
