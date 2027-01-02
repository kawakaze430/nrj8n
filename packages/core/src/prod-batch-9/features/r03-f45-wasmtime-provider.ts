import { createHash, randomUUID, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	PureWasmtimeRunner,
	WasmProcessError,
	validatePureWasm,
	type WasmtimeBinary,
} from './r03-f45-wasm-policy';
import {
	sandboxDigest,
	validateSandboxProfile,
	signSandboxReceipt,
	verifySandboxReceipt,
	type SandboxProfile,
	type SandboxExecutionReceipt,
} from './r03-f45-sandbox-protocol';
type Signed = { receipt: SandboxExecutionReceipt; signature: string };
type Lookup = { state: 'absent' | 'unknown' } | ({ state: 'found' } & Signed);
export interface NativeWasmArtifacts {
	/** This trusted host adapter must check exact tenant/workspace relationship
	 * before returning a compiled artifact or input. Never resolve arbitrary paths. */
	readModule(profile: SandboxProfile, signal: AbortSignal): Promise<Uint8Array>;
	readScalar(profile: SandboxProfile, inputRef: string, signal: AbortSignal): Promise<number>;
}
export class PureWasmtimeProvider {
	private readonly runner: PureWasmtimeRunner;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly binary: WasmtimeBinary,
		private readonly artifacts: NativeWasmArtifacts,
		private readonly signer: KeyObject,
		private readonly keyId: string,
	) {
		if (
			signer.type !== 'private' ||
			signer.asymmetricKeyType !== 'ed25519' ||
			!/^[A-Za-z0-9_.:/-]{1,160}$/.test(keyId)
		)
			throw Error('Native Wasmtime attestation signer required.');
		this.runner = new PureWasmtimeRunner(binary);
	}
	private check(p: SandboxProfile) {
		validateSandboxProfile(p);
		if (
			p.runtime !== 'wasmtime' ||
			p.language !== 'wasm' ||
			p.runtimeImageDigest !== this.binary.sha256
		)
			throw Error('Native Wasmtime binary or ABI not approved.');
	}
	async lookup(p: SandboxProfile, operationId: string): Promise<Lookup> {
		this.check(p);
		const table = qualifyNrj8nTable(this.db, 'nrj8n_f45_local_results');
		const r = (
			await this.db.query<{
				state: string;
				profile_digest: string;
				receipt: SandboxExecutionReceipt | null;
				signature: string | null;
			}>(
				`SELECT state,profile_digest,receipt,signature FROM ${table} WHERE tenant_id=$1 AND operation_id=$2`,
				[p.tenantId, operationId],
			)
		).rows[0];
		if (!r) return { state: 'absent' };
		if (r.profile_digest !== sandboxDigest(p))
			throw Error('Native Wasmtime operation binding mismatch.');
		if (r.state === 'running') return { state: 'unknown' };
		if (!r.receipt || !r.signature) throw Error('Native Wasmtime result evidence missing.');
		return { state: 'found', receipt: r.receipt, signature: r.signature };
	}
	async execute(
		p: SandboxProfile,
		operationId: string,
		inputRef: string,
		inputDigest: string,
		signal: AbortSignal,
	): Promise<Signed> {
		this.check(p);
		const prior = await this.lookup(p, operationId);
		if (prior.state === 'found') {
			if (prior.receipt.inputDigest !== inputDigest)
				throw Error('Native Wasmtime input binding mismatch.');
			return prior;
		}
		if (prior.state === 'unknown')
			throw Error('Native Wasmtime operation already running or outcome unknown.');
		const [module, input] = await Promise.all([
			this.artifacts.readModule(p, signal),
			this.artifacts.readScalar(p, inputRef, signal),
		]);
		if (
			createHash('sha256').update(module).digest('hex') !== p.artifactDigest ||
			sandboxDigest(input) !== inputDigest
		)
			throw Error('Native Wasmtime artifact or input digest mismatch.');
		const limits = {
			memoryLimitMb: p.memoryLimitMb,
			fuel: p.fuel,
			wallMs: Math.min(p.cpuQuotaMs, p.wallMs),
		};
		validatePureWasm(module, limits);
		if (!Number.isSafeInteger(input) || input < -2147483648 || input > 2147483647 || signal.aborted)
			throw Error('Native Wasmtime scalar or cancellation invalid.');
		const table = qualifyNrj8nTable(this.db, 'nrj8n_f45_local_results'),
			profileDigest = sandboxDigest(p);
		const reserved = await this.db.query(
			`INSERT INTO ${table}(tenant_id,operation_id,profile_digest,input_digest,state) VALUES($1,$2,$3,$4,'running') ON CONFLICT DO NOTHING RETURNING operation_id`,
			[p.tenantId, operationId, profileDigest, inputDigest],
		);
		if (reserved.rowCount !== 1) throw Error('Native Wasmtime operation already reserved.');
		let outcome: SandboxExecutionReceipt['outcome'] = 'completed',
			value: number | null = null,
			elapsedMs: number;
		try {
			const result = await this.runner.execute(module, input, limits, signal);
			value = result.value;
			elapsedMs = result.elapsedMs;
		} catch (e) {
			if (!(e instanceof WasmProcessError)) throw e;
			outcome = e.terminated ? 'terminated' : 'trapped';
			elapsedMs = e.elapsedMs;
		}
		// A scheduling delay beyond the configured wall budget is not acceptable evidence.
		// Leave an unknown reservation rather than forge compliant timing.
		if (elapsedMs > p.wallMs || (outcome === 'completed' && elapsedMs > p.cpuQuotaMs))
			throw Error('Native Wasmtime wall limit exceeded before evidence settlement.');
		const outputBytes = value === null ? 0 : Buffer.byteLength(canonicalNrj8nJson(value), 'utf8');
		if (outputBytes > p.maxOutputBytes) throw Error('Native Wasmtime output exceeds profile.');
		const receipt: SandboxExecutionReceipt = {
			tenantId: p.tenantId,
			workspaceId: p.workspaceId,
			bindingDigest: profileDigest,
			operationId,
			runtime: 'wasmtime',
			runtimeImageDigest: p.runtimeImageDigest,
			artifactDigest: p.artifactDigest,
			inputDigest,
			outputDigest: value === null ? null : sandboxDigest(value),
			outputRef: value === null ? null : 'wasm-result:' + operationId,
			outputBytes,
			isolation: 'ephemeral',
			hostFs: 'denied',
			hostNetwork: 'denied',
			evidenceKind: 'wasmtime-fuel-wall-linear',
			memoryLimitBytes: p.memoryLimitMb * 1024 * 1024,
			cpuLimitMs: p.cpuQuotaMs,
			fuelLimit: p.fuel,
			memoryPeakBytes: null,
			cpuMs: null,
			elapsedMs,
			coldStartMs: null,
			outcome,
			sessionRef: randomUUID(),
			keyId: this.keyId,
		};
		const signature = signSandboxReceipt(receipt, this.signer);
		const written = await this.db.query(
			`UPDATE ${table} SET state='finished',receipt=$3::jsonb,signature=$4,output_json=$5::jsonb WHERE tenant_id=$1 AND operation_id=$2 AND state='running' RETURNING operation_id`,
			[
				p.tenantId,
				operationId,
				canonicalNrj8nJson(receipt),
				signature,
				value === null ? null : canonicalNrj8nJson(value),
			],
		);
		if (written.rowCount !== 1) throw Error('Native Wasmtime result commit conflict.');
		return { receipt, signature };
	}
	/** Called only by a trusted tenant-scoped host adapter, after authorization. */
	async readOutput(
		p: SandboxProfile,
		operationId: string,
		publicKey: KeyObject,
		inputDigest: string,
	) {
		const found = await this.lookup(p, operationId);
		if (found.state !== 'found' || found.receipt.outcome !== 'completed') return null;
		verifySandboxReceipt(found.receipt, p, operationId, inputDigest, found.signature, publicKey);
		const r = (
			await this.db.query<{ output_json: number | null }>(
				`SELECT output_json FROM ${qualifyNrj8nTable(this.db, 'nrj8n_f45_local_results')} WHERE tenant_id=$1 AND operation_id=$2`,
				[p.tenantId, operationId],
			)
		).rows[0];
		if (
			!r ||
			typeof r.output_json !== 'number' ||
			sandboxDigest(r.output_json) !== found.receipt.outputDigest
		)
			throw Error('Native Wasmtime output evidence mismatch.');
		return r.output_json;
	}
}
