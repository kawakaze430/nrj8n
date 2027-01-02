import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const SANDBOX_RUNTIMES = ['wasmtime', 'gvisor', 'daytona-microvm'] as const;
export type SandboxRuntime = (typeof SANDBOX_RUNTIMES)[number];
export type SandboxLanguage = 'wasm' | 'js' | 'python' | 'rust';
export interface SandboxProfile {
	tenantId: string;
	workspaceId: string;
	workflowRef: string;
	nodeRef: string;
	profileRef: string;
	artifactRef: string;
	artifactDigest: string;
	runtime: SandboxRuntime;
	language: SandboxLanguage;
	runtimeImageDigest: string;
	memoryLimitMb: number;
	cpuQuotaMs: number;
	wallMs: number;
	fuel: number;
	maxOutputBytes: number;
	hostFs: 'denied';
	hostNetwork: 'denied';
	ephemeral: true;
}
export interface SandboxExecutionReceipt {
	bindingDigest: string;
	operationId: string;
	tenantId: string;
	workspaceId: string;
	runtime: SandboxRuntime;
	runtimeImageDigest: string;
	artifactDigest: string;
	inputDigest: string;
	outputDigest: string | null;
	outputRef: string | null;
	outputBytes: number;
	isolation: 'ephemeral';
	hostFs: 'denied';
	hostNetwork: 'denied';
	memoryPeakBytes: number | null;
	cpuMs: number | null;
	evidenceKind: 'wasmtime-fuel-wall-linear' | 'native-cgroup';
	memoryLimitBytes: number;
	cpuLimitMs: number;
	fuelLimit: number;
	elapsedMs: number;
	coldStartMs: number | null;
	outcome: 'completed' | 'trapped' | 'terminated';
	sessionRef: string;
	keyId: string;
}
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const exact = (v: unknown, k: string) =>
	!!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === k;
const bounded = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const measured = (v: unknown, max: number): v is number =>
	typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max;
export class SandboxProtocolError extends Error {}
export const sandboxDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export function validateSandboxProfile(p: SandboxProfile) {
	if (
		!exact(
			p,
			'artifactDigest,artifactRef,cpuQuotaMs,ephemeral,fuel,hostFs,hostNetwork,language,maxOutputBytes,memoryLimitMb,nodeRef,profileRef,runtime,runtimeImageDigest,tenantId,wallMs,workflowRef,workspaceId',
		) ||
		![p.tenantId, p.workspaceId, p.workflowRef, p.nodeRef, p.profileRef, p.artifactRef].every(
			ref,
		) ||
		![p.artifactDigest, p.runtimeImageDigest].every(hex) ||
		!SANDBOX_RUNTIMES.includes(p.runtime) ||
		!['wasm', 'js', 'python', 'rust'].includes(p.language) ||
		!bounded(p.memoryLimitMb, 16, 512) ||
		!bounded(p.cpuQuotaMs, 50, 30000) ||
		!bounded(p.wallMs, p.cpuQuotaMs, 30000) ||
		!bounded(p.fuel, 100, 50000000) ||
		!bounded(p.maxOutputBytes, 1, 1048576) ||
		p.hostFs !== 'denied' ||
		p.hostNetwork !== 'denied' ||
		!Object.is(p.ephemeral, true)
	)
		throw new SandboxProtocolError(
			'Native sandbox profile is not an exact isolated bounded runtime.',
		);
	// Wasmtime requires a compiled Wasm artifact, not source JS/Python/Rust.
	// A language compiler/interpreter image is a separately attested provider.
	if (p.runtime === 'wasmtime' && p.language !== 'wasm')
		throw new SandboxProtocolError('Wasmtime requires a verified compiled Wasm artifact.');
	return p;
}
export function signSandboxReceipt(r: SandboxExecutionReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw new SandboxProtocolError('Trusted sandbox signing key required.');
	return sign(
		null,
		Buffer.from(canonicalNrj8nJson(['f45-isolated-execution-v1', r])),
		key,
	).toString('hex');
}
function invalidReceiptScope(
	r: SandboxExecutionReceipt,
	p: SandboxProfile,
	operationId: string,
	inputDigest: string,
) {
	return (
		!exact(
			r,
			'artifactDigest,bindingDigest,coldStartMs,cpuLimitMs,cpuMs,elapsedMs,evidenceKind,fuelLimit,hostFs,hostNetwork,inputDigest,isolation,keyId,memoryLimitBytes,memoryPeakBytes,operationId,outcome,outputBytes,outputDigest,outputRef,runtime,runtimeImageDigest,sessionRef,tenantId,workspaceId',
		) ||
		r.bindingDigest !== sandboxDigest(p) ||
		r.operationId !== operationId ||
		r.tenantId !== p.tenantId ||
		r.workspaceId !== p.workspaceId ||
		r.runtime !== p.runtime ||
		r.runtimeImageDigest !== p.runtimeImageDigest ||
		r.artifactDigest !== p.artifactDigest ||
		r.inputDigest !== inputDigest ||
		!hex(operationId) ||
		!hex(inputDigest) ||
		r.isolation !== 'ephemeral' ||
		r.hostFs !== 'denied' ||
		r.hostNetwork !== 'denied'
	);
}
function invalidReceiptLimits(r: SandboxExecutionReceipt, p: SandboxProfile) {
	return (
		r.memoryLimitBytes !== p.memoryLimitMb * 1024 * 1024 ||
		r.cpuLimitMs !== p.cpuQuotaMs ||
		r.fuelLimit !== p.fuel ||
		!(r.evidenceKind === 'native-cgroup'
			? bounded(r.memoryPeakBytes, 0, r.memoryLimitBytes) && measured(r.cpuMs, p.cpuQuotaMs)
			: r.evidenceKind === 'wasmtime-fuel-wall-linear' &&
				p.runtime === 'wasmtime' &&
				r.memoryPeakBytes === null &&
				r.cpuMs === null &&
				r.coldStartMs === null) ||
		!measured(r.elapsedMs, p.wallMs) ||
		!(r.coldStartMs === null || measured(r.coldStartMs, r.elapsedMs))
	);
}
function invalidReceiptOutcome(r: SandboxExecutionReceipt, p: SandboxProfile) {
	return (
		!['completed', 'trapped', 'terminated'].includes(r.outcome) ||
		!bounded(r.outputBytes, 0, p.maxOutputBytes) ||
		!ref(r.keyId) ||
		!ref(r.sessionRef) ||
		!(r.outcome === 'completed'
			? hex(r.outputDigest) && ref(r.outputRef)
			: r.outputDigest === null && r.outputRef === null && r.outputBytes === 0)
	);
}
function invalidReceiptSignature(r: SandboxExecutionReceipt, signature: string, key: KeyObject) {
	return (
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonicalNrj8nJson(['f45-isolated-execution-v1', r])),
			key,
			Buffer.from(signature, 'hex'),
		)
	);
}
export function verifySandboxReceipt(
	r: SandboxExecutionReceipt,
	p: SandboxProfile,
	operationId: string,
	inputDigest: string,
	signature: string,
	key: KeyObject,
) {
	validateSandboxProfile(p);
	if (
		invalidReceiptScope(r, p, operationId, inputDigest) ||
		invalidReceiptLimits(r, p) ||
		invalidReceiptOutcome(r, p) ||
		invalidReceiptSignature(r, signature, key)
	)
		throw new SandboxProtocolError('Invalid signed runtime isolation or resource evidence.');
	return r;
}
