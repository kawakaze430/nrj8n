import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
	createPublicKey,
	randomBytes,
	sign,
	verify,
	type KeyObject,
} from 'node:crypto';

export const GITOPS_GENESIS = '0'.repeat(64);
export const digestHex = (value: string | Buffer) =>
	createHash('sha256').update(value).digest('hex');
const HEX64 = /^[a-f0-9]{64}$/;
export interface PolicyRule {
	name: string;
	requires: readonly string[];
}
export interface PolicyEvidence {
	name: string;
	passed: boolean;
	artifactDigest: string;
}
export const REQUIRED_GITOPS_POLICY: readonly PolicyRule[] = [
	{ name: 'schema', requires: [] },
	{ name: 'lint', requires: ['schema'] },
	{ name: 'security', requires: ['schema', 'lint'] },
];

/** Real DAG evaluation over trusted policy evidence; no client-supplied passed flags. */
export function evaluatePolicyDag(
	rules: readonly PolicyRule[],
	evidence: readonly PolicyEvidence[],
) {
	if (rules.length < 1 || rules.length > 100 || evidence.length !== rules.length)
		throw new Error('Policy evidence incomplete.');
	const byName = new Map(rules.map((rule) => [rule.name, rule]));
	const checks = new Map(evidence.map((check) => [check.name, check]));
	if (byName.size !== rules.length || checks.size !== evidence.length)
		throw new Error('Duplicate policy rule or evidence.');
	const visiting = new Set<string>(),
		completed = new Set<string>(),
		ordered: PolicyEvidence[] = [];
	function visit(name: string) {
		if (completed.has(name)) return;
		if (visiting.has(name)) throw new Error('Policy rule cycle.');
		const rule = byName.get(name),
			check = checks.get(name);
		if (!rule || !check) throw new Error('Missing policy dependency or evidence.');
		visiting.add(name);
		for (const dependency of [...rule.requires].sort()) visit(dependency);
		if (!Object.is(check.passed, true) || !HEX64.test(check.artifactDigest))
			throw new Error('Policy gate failed.');
		visiting.delete(name);
		completed.add(name);
		ordered.push({ name, passed: true, artifactDigest: check.artifactDigest });
	}
	for (const name of [...byName.keys()].sort()) visit(name);
	return { ordered, evidenceDigest: digestHex(JSON.stringify(ordered)) };
}

export interface GitOpsCommitManifest {
	tenantId: string;
	createdBy: string;
	workflowId: string;
	branch: string;
	semver: string;
	parentDigest: string;
	contentDigest: string;
	policyEvidenceDigest: string;
	keyId: string;
}

export function publicKeyId(publicKey: KeyObject) {
	if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519')
		throw new Error('Ed25519 public key required.');
	return digestHex(publicKey.export({ type: 'spki', format: 'der' }));
}
function material(manifest: GitOpsCommitManifest) {
	for (const value of [
		manifest.parentDigest,
		manifest.contentDigest,
		manifest.policyEvidenceDigest,
		manifest.keyId,
	]) {
		if (!HEX64.test(value)) throw new Error('Invalid manifest digest.');
	}
	for (const value of [
		manifest.tenantId,
		manifest.createdBy,
		manifest.workflowId,
		manifest.branch,
		manifest.semver,
	]) {
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0')
		)
			throw new Error('Invalid manifest identity.');
	}
	return Buffer.from(
		JSON.stringify([
			'nrj8n-gitops-ed25519-v1',
			manifest.tenantId,
			manifest.createdBy,
			manifest.workflowId,
			manifest.branch,
			manifest.semver,
			manifest.parentDigest,
			manifest.contentDigest,
			manifest.policyEvidenceDigest,
			manifest.keyId,
		]),
		'utf8',
	);
}
export function signGitOpsManifest(
	input: Omit<GitOpsCommitManifest, 'keyId'>,
	privateKey: KeyObject,
) {
	if (privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519')
		throw new Error('Ed25519 signing key required.');
	const manifest = { ...input, keyId: publicKeyId(createPublicKey(privateKey)) };
	const bytes = material(manifest);
	return {
		manifest,
		revisionDigest: digestHex(bytes),
		commitSignatureHex: sign(null, bytes, privateKey).toString('hex'),
	};
}
export function verifyGitOpsManifest(
	manifest: GitOpsCommitManifest,
	revisionDigest: string,
	signatureHex: string,
	publicKey: KeyObject,
) {
	try {
		if (
			!HEX64.test(revisionDigest) ||
			!/^[a-f0-9]{128}$/.test(signatureHex) ||
			publicKeyId(publicKey) !== manifest.keyId
		)
			return false;
		const bytes = material(manifest);
		return (
			digestHex(bytes) === revisionDigest &&
			verify(null, bytes, publicKey, Buffer.from(signatureHex, 'hex'))
		);
	} catch {
		return false;
	}
}

export interface SealedWorkflowDefinition {
	alg: 'AES-256-GCM';
	iv: string;
	tag: string;
	ciphertext: string;
}
function key(secret: string) {
	if (!/^[a-f0-9]{64}$/i.test(secret)) throw new Error('Invalid GitOps encryption key.');
	return createHmac('sha256', Buffer.from(secret, 'hex'))
		.update('nrj8n-gitops-workflow-definition-v1')
		.digest();
}
function aad(tenantId: string, workflowId: string, revisionDigest: string) {
	return Buffer.from(
		JSON.stringify(['nrj8n-gitops-workflow-v1', tenantId, workflowId, revisionDigest]),
		'utf8',
	);
}
export function sealWorkflowDefinition(
	secret: string,
	tenantId: string,
	workflowId: string,
	revisionDigest: string,
	canonicalDefinition: string,
): SealedWorkflowDefinition {
	if (Buffer.byteLength(canonicalDefinition, 'utf8') > 256 * 1024)
		throw new RangeError('Workflow definition exceeds 256 KiB.');
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key(secret), iv);
	cipher.setAAD(aad(tenantId, workflowId, revisionDigest));
	const ciphertext = Buffer.concat([cipher.update(canonicalDefinition, 'utf8'), cipher.final()]);
	return {
		alg: 'AES-256-GCM',
		iv: iv.toString('base64'),
		tag: cipher.getAuthTag().toString('base64'),
		ciphertext: ciphertext.toString('base64'),
	};
}
export function openWorkflowDefinition(
	secret: string,
	tenantId: string,
	workflowId: string,
	revisionDigest: string,
	blob: SealedWorkflowDefinition,
) {
	if (blob.alg !== 'AES-256-GCM' || blob.ciphertext.length > 350_000)
		throw new Error('Invalid encrypted workflow.');
	const iv = Buffer.from(blob.iv, 'base64'),
		tag = Buffer.from(blob.tag, 'base64');
	if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid encrypted workflow.');
	const decipher = createDecipheriv('aes-256-gcm', key(secret), iv);
	decipher.setAAD(aad(tenantId, workflowId, revisionDigest));
	decipher.setAuthTag(tag);
	return Buffer.concat([
		decipher.update(Buffer.from(blob.ciphertext, 'base64')),
		decipher.final(),
	]).toString('utf8');
}
