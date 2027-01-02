import { z } from 'zod';

import {
	AutoscalingValidationError,
	type QueueScaleAdapter,
	type QueueScaleAuthorizer,
	type QueueScaleRequest,
	type QueueTelemetryProvider,
} from './r03-f06-queue-mode';
import {
	deploymentFence,
	deploymentPatch,
	deploymentReceipt,
	stableDeployment,
	validateDeploymentBinding,
	type DeploymentState,
} from './r03-f06-deployment-proof';

const Ref = z
	.string()
	.min(1)
	.max(63)
	.regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/);
const Pool = z
	.string()
	.min(1)
	.max(58)
	.regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/);
const KubeName = z
	.string()
	.min(1)
	.max(63)
	.regex(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/);
const Binding = z
	.object({
		tenantId: Ref,
		poolName: Pool,
		namespace: KubeName,
		deployment: KubeName,
		deploymentUid: z.string().min(1).max(255),
		maxWorkers: z.number().int().min(1).max(1000),
		allowScaleDown: z.boolean().default(false),
		minimumGraceSeconds: z.number().int().min(60).max(3600).default(300),
		configureActors: z.array(Ref).min(1).max(100),
		workerActors: z.array(Ref).min(1).max(100),
	})
	.strict();
const Config = z
	.object({
		apiBase: z.string().url().max(2048),
		tokenEnv: z.string().regex(/^[A-Z][A-Z0-9_]{1,127}$/),
		bindings: z.array(Binding).min(1).max(512),
	})
	.strict();
export type NativeQueueScalingBinding = z.infer<typeof Binding> & { queueName: string };
export type NativeQueueScalingConfig = {
	apiBase: string;
	tokenEnv: string;
	bindings: NativeQueueScalingBinding[];
};
type Principal = { tenantId: string; actorId: string };
type Access = Parameters<QueueScaleAuthorizer>[2];
type QueueCounts = { waiting: number; active: number };
type QueueRead = (binding: NativeQueueScalingBinding) => Promise<QueueCounts>;
type ScopeCheck = (
	principal: Principal,
	binding: NativeQueueScalingBinding,
	action: Access,
) => Promise<boolean>;
const unavailable = () =>
	new AutoscalingValidationError(
		'Authoritative queue or deployment state is unavailable.',
		'SCALE_PROVIDER_UNAVAILABLE',
		503,
	);
const denied = () =>
	new AutoscalingValidationError(
		'Configured queue or deployment scope denied.',
		'QUEUE_ACCESS_DENIED',
		403,
	);
export function parseNativeQueueScalingConfig(raw: string): NativeQueueScalingConfig {
	if (Buffer.byteLength(raw, 'utf8') > 512 * 1024) throw denied();
	const x = Config.parse(JSON.parse(raw)),
		url = new URL(x.apiBase);
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.search ||
		url.hash ||
		url.pathname !== '/'
	)
		throw denied();
	const pools = new Set<string>(),
		deployments = new Set<string>(),
		uids = new Set<string>();
	const bindings = x.bindings.map((b) => {
		const resource = b.namespace + '/' + b.deployment;
		if (
			pools.has(b.poolName) ||
			deployments.has(resource) ||
			uids.has(b.deploymentUid) ||
			new Set(b.configureActors).size !== b.configureActors.length ||
			new Set(b.workerActors).size !== b.workerActors.length
		)
			throw denied();
		pools.add(b.poolName);
		deployments.add(resource);
		uids.add(b.deploymentUid);
		return { ...b, queueName: 'jobs-' + b.poolName };
	});
	return { apiBase: url.origin, tokenEnv: x.tokenEnv, bindings };
}
export function reservedQueueOwner(raw: string | undefined, pool: string) {
	if (!raw) return undefined;
	return parseNativeQueueScalingConfig(raw).bindings.find((b) => b.poolName === pool)?.tenantId;
}
const Counter = z.number().int().min(0).max(1000);
const Deployment = z.object({
	apiVersion: z.literal('apps/v1'),
	kind: z.literal('Deployment'),
	metadata: z.object({
		uid: z.string().min(1),
		name: z.string().min(1),
		namespace: z.string().min(1),
		resourceVersion: z.string().min(1).max(255),
		generation: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
		labels: z.record(z.string(), z.string()),
		annotations: z.record(z.string(), z.string()).optional(),
	}),
	spec: z.object({
		replicas: Counter,
		template: z.object({
			spec: z.object({
				terminationGracePeriodSeconds: z.number().int().min(0).max(3600).optional(),
			}),
		}),
	}),
	status: z
		.object({
			observedGeneration: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).default(0),
			replicas: Counter.default(0),
			readyReplicas: Counter.default(0),
			availableReplicas: Counter.default(0),
			updatedReplicas: Counter.default(0),
		})
		.default({
			observedGeneration: 0,
			replicas: 0,
			readyReplicas: 0,
			availableReplicas: 0,
			updatedReplicas: 0,
		}),
});
function parseDeployment(value: unknown): DeploymentState {
	const d = Deployment.parse(value);
	return {
		uid: d.metadata.uid,
		name: d.metadata.name,
		namespace: d.metadata.namespace,
		resourceVersion: d.metadata.resourceVersion,
		generation: d.metadata.generation,
		labels: d.metadata.labels,
		annotations: d.metadata.annotations ?? {},
		annotationsPresent: d.metadata.annotations !== undefined,
		replicas: d.spec.replicas,
		observedGeneration: d.status.observedGeneration,
		currentReplicas: d.status.replicas,
		readyReplicas: d.status.readyReplicas,
		availableReplicas: d.status.availableReplicas,
		updatedReplicas: d.status.updatedReplicas,
		graceSeconds: d.spec.template.spec.terminationGracePeriodSeconds ?? 0,
	};
}
async function boundedDeployment(response: Response) {
	const max = 2 * 1024 * 1024;
	if (!response.ok || !response.body || Number(response.headers.get('content-length') ?? 0) > max) {
		await response.body?.cancel().catch(() => {});
		throw unavailable();
	}
	const stream = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let bytes = 0;
	try {
		while (true) {
			const part = await stream.read();
			if (part.done) break;
			bytes += part.value.byteLength;
			if (bytes > max) throw unavailable();
			chunks.push(part.value);
		}
		return parseDeployment(JSON.parse(Buffer.concat(chunks, bytes).toString('utf8')) as unknown);
	} finally {
		await stream.cancel().catch(() => {});
	}
}
async function boundedQueue(work: () => Promise<QueueCounts>) {
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const value = await Promise.race([
			work(),
			new Promise<never>((_resolve, reject) => {
				timer = setTimeout(() => reject(unavailable()), 5000);
			}),
		]);
		if (
			!Number.isSafeInteger(value.waiting) ||
			value.waiting < 0 ||
			value.waiting > 10000000 ||
			!Number.isSafeInteger(value.active) ||
			value.active < 0 ||
			value.active > 10000000
		)
			throw unavailable();
		return value;
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}
/** Direct Kubernetes Deployment CAS paired with native Bull telemetry. The
 * provider fence records original deployment UID/generation/annotation;
 * an unknown post-dispatch change never authorizes a second mutation. */
export class KubernetesQueueAutoscaler implements QueueScaleAdapter {
	constructor(
		private readonly config: NativeQueueScalingConfig,
		private readonly actor: Principal,
		private readonly secrets: (env: string) => string | undefined,
		private readonly readQueue: QueueRead,
		private readonly checkScope: ScopeCheck,
		private readonly transport: typeof fetch = fetch,
		private readonly clock: () => number = Date.now,
	) {}
	private binding(p: Principal, queueName: string) {
		if (p.tenantId !== this.actor.tenantId) return undefined;
		return this.config.bindings.find((b) => b.tenantId === p.tenantId && b.queueName === queueName);
	}
	readonly authorize: QueueScaleAuthorizer = async (p, queueName, action) => {
		const binding = this.binding(p, queueName);
		if (!binding) return false;
		const configured =
			action === 'dispatch'
				? binding.workerActors.includes(p.actorId)
				: action === 'reconcile' || action === 'read'
					? binding.workerActors.includes(p.actorId) || binding.configureActors.includes(p.actorId)
					: binding.configureActors.includes(p.actorId);
		return configured && (await this.checkScope(p, binding, action));
	};
	async visibleQueues(p: Principal, after?: string) {
		const candidates = this.config.bindings
			.filter((b) => b.tenantId === p.tenantId && (!after || b.queueName > after))
			.map((b) => b.queueName)
			.sort();
		const result: string[] = [];
		for (const queue of candidates) {
			if (await this.authorize(p, queue, 'read')) result.push(queue);
			if (result.length > 50) break;
		}
		return {
			queues: result.slice(0, 50),
			nextCursor: result.length > 50 ? (result[49] ?? null) : null,
		};
	}
	private async allowed(p: Principal, queue: string, action: Access) {
		const b = this.binding(p, queue);
		if (!b || !(await this.authorize(p, queue, action))) throw denied();
		return b;
	}
	private async request(b: NativeQueueScalingBinding, patch?: unknown) {
		const token = this.secrets(this.config.tokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const url = new URL(
			'/apis/apps/v1/namespaces/' +
				encodeURIComponent(b.namespace) +
				'/deployments/' +
				encodeURIComponent(b.deployment),
			this.config.apiBase,
		);
		try {
			const headers = {
				Authorization: 'Bearer ' + token,
				...(patch ? { 'Content-Type': 'application/json-patch+json' } : {}),
			};
			const d = await boundedDeployment(
				await this.transport(url, {
					method: patch ? 'PATCH' : 'GET',
					headers,
					body: patch ? JSON.stringify(patch) : undefined,
					redirect: 'error',
					signal: AbortSignal.timeout(5000),
				}),
			);
			validateDeploymentBinding(b, d);
			return d;
		} catch {
			throw unavailable();
		}
	}
	readonly observe: QueueTelemetryProvider = async (p, queue) => {
		const b = this.binding(p, queue);
		if (
			!b ||
			!(
				(await this.authorize(p, queue, 'reconcile')) ||
				(await this.authorize(p, queue, 'dispatch'))
			)
		)
			throw denied();
		const started = this.clock();
		const [state, counts] = await Promise.all([
			this.request(b),
			boundedQueue(async () => await this.readQueue(b)),
		]);
		if (!stableDeployment(state) || this.clock() - started > 5000) throw unavailable();
		const protectedWorkerFloor =
			!b.allowScaleDown ||
			counts.active > 0 ||
			counts.waiting > 0 ||
			state.graceSeconds < b.minimumGraceSeconds
				? state.readyReplicas
				: 0;
		return {
			telemetry: {
				observedAtMs: started,
				queueDepth: counts.waiting,
				inFlightJobs: counts.active,
				readyWorkers: state.readyReplicas,
				busyWorkers: Math.min(counts.active, state.readyReplicas),
				protectedWorkerFloor,
				observedQueryMemoryMb: null,
			},
			maxAuthorizedWorkers: b.maxWorkers,
			providerFence: deploymentFence(b, state),
		};
	};
	private async dispatchBinding(request: QueueScaleRequest) {
		if (request.tenantId !== this.actor.tenantId) throw denied();
		return await this.allowed(this.actor, request.queueName, 'dispatch');
	}
	async lookup(request: QueueScaleRequest) {
		const b = await this.dispatchBinding(request),
			d = await this.request(b);
		try {
			return deploymentReceipt(b, d, request);
		} catch {
			throw unavailable();
		}
	}
	async apply(request: QueueScaleRequest) {
		const b = await this.dispatchBinding(request),
			d = await this.request(b);
		try {
			const previous = deploymentReceipt(b, d, request);
			if (previous) return previous;
			const counts = await boundedQueue(async () => await this.readQueue(b));
			// The current native route/actor is rechecked immediately before CAS.
			await this.dispatchBinding(request);
			const patch = deploymentPatch(b, d, request, counts);
			const updated = await this.request(b, patch);
			const receipt = deploymentReceipt(b, updated, request);
			if (!receipt) throw unavailable();
			return receipt;
		} catch {
			throw unavailable();
		}
	}
}
