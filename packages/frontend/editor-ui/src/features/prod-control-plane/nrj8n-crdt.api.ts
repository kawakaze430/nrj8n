type Obj = Record<string, unknown>;
const object = (value: unknown): Obj => {
	if (!value || typeof value !== 'object' || Array.isArray(value))
		throw new Error('Invalid collaboration response.');
	return value as Obj;
};
const ref = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[A-Za-z0-9_.:-]{1,128}$/.test(v) &&
	!['.', '..', '__proto__', 'constructor', 'prototype'].includes(v);
const clock = (v: unknown): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= 1_000_000_000;
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const uuid = (v: unknown): v is string =>
	typeof v === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v);
export type Position = [number, number];
export type NodePosition = { id: string; position: Position };
export type Vector = Record<string, number>;
export type RegisterValue = {
	clientId: string;
	seq: number;
	kind: 'set' | 'delete';
	value: Position | null;
};
export type Register = { nodeId: string; field: 'position'; values: RegisterValue[] };
export type Snapshot = {
	id: string;
	documentId: string;
	status: 'active' | 'readonly' | 'archived';
	version: number;
	stateDigest: string;
	state: { vector: Vector; registers: Register[] };
};
export type Collaboration = {
	baseline: { workflowId: string; versionId: string; checksum: string; nodes: NodePosition[] };
	snapshot: Snapshot | null;
	presence: number;
};
export type Device = { clientId: string; token: string };
export type Edit = {
	seq: number;
	deps: Vector;
	nodeId: string;
	field: 'position';
	kind: 'set' | 'delete';
	value: Position | null;
};
export function position(value: unknown): value is Position {
	return (
		Array.isArray(value) &&
		value.length === 2 &&
		[value[0], value[1]].every(
			(v) => typeof v === 'number' && Number.isFinite(v) && Math.abs(v) <= 1_000_000,
		)
	);
}
function vector(value: unknown): Vector {
	const entries = Object.entries(object(value));
	if (entries.length > 100 || entries.some(([k, v]) => !ref(k) || !clock(v)))
		throw new Error('Invalid collaboration vector.');
	return Object.fromEntries(entries) as Vector;
}
function parseSnapshot(value: unknown, workflow: string): Snapshot | null {
	if (value === null) return null;
	const s = object(value),
		state = object(s.state);
	if (
		!uuid(s.id) ||
		s.documentId !== workflow ||
		!['active', 'readonly', 'archived'].includes(String(s.status)) ||
		!Number.isSafeInteger(s.version) ||
		Number(s.version) < 1 ||
		!digest(s.stateDigest) ||
		!Array.isArray(state.registers) ||
		state.registers.length > 1000
	)
		throw new Error('Invalid collaboration snapshot.');
	const registers = state.registers.map((raw) => {
		const r = object(raw);
		if (
			!ref(r.nodeId) ||
			r.field !== 'position' ||
			!Array.isArray(r.values) ||
			r.values.length < 1 ||
			r.values.length > 100
		)
			throw new Error('Invalid collaboration register.');
		const values = r.values.map((raw) => {
			const v = object(raw);
			if (
				!ref(v.clientId) ||
				!clock(v.seq) ||
				v.seq < 1 ||
				(v.kind !== 'set' && v.kind !== 'delete') ||
				(v.kind === 'set' ? !position(v.value) : v.value !== null)
			)
				throw new Error('Invalid collaboration value.');
			return {
				clientId: v.clientId,
				seq: v.seq,
				kind: v.kind as RegisterValue['kind'],
				value: v.value as Position | null,
			};
		});
		return { nodeId: r.nodeId, field: 'position' as const, values };
	});
	return {
		id: s.id,
		documentId: workflow,
		status: s.status as Snapshot['status'],
		version: Number(s.version),
		stateDigest: s.stateDigest,
		state: { vector: vector(state.vector), registers },
	};
}
export function makeEdit(
	snapshot: Snapshot,
	device: Device,
	nodeId: string,
	value: Position | null,
): Edit {
	if (
		snapshot.status !== 'active' ||
		!ref(nodeId) ||
		(value !== null && !position(value)) ||
		!ref(device.clientId)
	)
		throw new Error('Invalid collaboration edit.');
	const deps = { ...snapshot.state.vector },
		seq = (Object.hasOwn(deps, device.clientId) ? deps[device.clientId] : 0) + 1;
	if (!clock(seq)) throw new Error('Collaboration clock exhausted.');
	return { seq, deps, nodeId, field: 'position', kind: value === null ? 'delete' : 'set', value };
}
export function effectivePosition(data: Collaboration, nodeId: string) {
	const native = data.baseline.nodes.find((n) => n.id === nodeId);
	const r = data.snapshot?.state.registers.find((r) => r.nodeId === nodeId);
	if (!native) return { value: null, conflict: false };
	if (!r) return { value: native.position, conflict: false };
	if (r.values.length !== 1) return { value: native.position, conflict: true };
	return {
		value: r.values[0].kind === 'set' ? r.values[0].value : native.position,
		conflict: false,
	};
}
export class NativeCrdtClient {
	constructor(
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private path(project: string, workflow: string, id?: string) {
		if (!ref(project) || !ref(workflow) || (id !== undefined && !uuid(id)))
			throw new Error('Invalid workflow collaboration scope.');
		return (
			'/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence/' +
			encodeURIComponent(project) +
			'/' +
			encodeURIComponent(workflow) +
			(id ? '/' + id : '')
		);
	}
	private async request(
		path: string,
		method: 'GET' | 'POST' | 'PATCH',
		signal: AbortSignal,
		payload?: Obj,
		key?: string,
		device?: Device,
	) {
		const response = await this.transport(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: {
				accept: 'application/json',
				...(payload ? { 'content-type': 'application/json' } : {}),
				...(key ? { 'idempotency-key': key } : {}),
				...(device ? { 'x-nrj8n-device': device.token } : {}),
			},
			...(payload ? { body: JSON.stringify({ schemaVersion: 1, ...payload }) } : {}),
			signal,
		});
		if (!response.ok)
			throw new Error('Collaboration request failed (HTTP ' + response.status + ').');
		const text = await response.text();
		if (text.length > 2097152) throw new Error('Collaboration response exceeds limit.');
		const data = object(object(JSON.parse(text)).data);
		if (data.schemaVersion !== 1 || data.protocol !== 'nrj8n-causal-register-v1')
			throw new Error('Invalid collaboration protocol.');
		return data;
	}
	async read(project: string, workflow: string, signal: AbortSignal): Promise<Collaboration> {
		const d = await this.request(this.path(project, workflow), 'GET', signal),
			b = object(d.baseline);
		if (
			b.workflowId !== workflow ||
			!ref(b.versionId) ||
			typeof b.checksum !== 'string' ||
			!b.checksum ||
			b.checksum.length > 256 ||
			!Array.isArray(b.nodes) ||
			b.nodes.length > 1000 ||
			!Array.isArray(d.presence) ||
			d.presence.length > 100
		)
			throw new Error('Invalid native collaboration baseline.');
		const nodes = b.nodes.map((raw) => {
			const n = object(raw);
			if (!ref(n.id) || !position(n.position)) throw new Error('Invalid native node position.');
			return { id: n.id, position: n.position };
		});
		if (new Set(nodes.map((n) => n.id)).size !== nodes.length)
			throw new Error('Duplicate native node identity.');
		return {
			baseline: { workflowId: workflow, versionId: b.versionId, checksum: b.checksum, nodes },
			snapshot: parseSnapshot(d.snapshot, workflow),
			presence: d.presence.length,
		};
	}
	async create(project: string, workflow: string, key: string, signal: AbortSignal) {
		const d = await this.request(this.path(project, workflow), 'POST', signal, {}, key);
		if (!uuid(d.id) || d.documentId !== workflow || d.version !== 1)
			throw new Error('Invalid collaboration create receipt.');
		return d.id;
	}
	async join(
		project: string,
		workflow: string,
		id: string,
		key: string,
		signal: AbortSignal,
		device?: Device,
	): Promise<Device> {
		const d = await this.request(
			this.path(project, workflow, id) + '/join',
			'POST',
			signal,
			{},
			key,
			device,
		);
		if (
			d.id !== id ||
			!ref(d.clientId) ||
			d.registered !== true ||
			typeof d.deviceToken !== 'string' ||
			d.deviceToken.length > 2048
		)
			throw new Error('Invalid collaboration device receipt.');
		return { clientId: d.clientId, token: d.deviceToken };
	}
	async apply(
		project: string,
		workflow: string,
		id: string,
		device: Device,
		operation: Edit,
		key: string,
		signal: AbortSignal,
	) {
		const d = await this.request(
			this.path(project, workflow, id) + '/operations',
			'POST',
			signal,
			{ operation },
			key,
			device,
		);
		if (d.id !== id || !Number.isSafeInteger(d.operationRevision) || !digest(d.stateDigest))
			throw new Error('Invalid collaboration operation receipt.');
		return d;
	}
	async heartbeat(
		project: string,
		workflow: string,
		id: string,
		device: Device,
		cursor: { x: number; y: number; nodeId?: string },
		signal: AbortSignal,
	) {
		const d = await this.request(
			this.path(project, workflow, id) + '/heartbeat',
			'POST',
			signal,
			{ cursor },
			undefined,
			device,
		);
		if (d.active !== true) throw new Error('Collaboration presence unavailable.');
	}
	async save(
		project: string,
		workflow: string,
		id: string,
		device: Device,
		version: number,
		expectedChecksum: string,
		key: string,
		signal: AbortSignal,
	) {
		const d = await this.request(
			this.path(project, workflow, id) + '/save-draft',
			'POST',
			signal,
			{ version, expectedChecksum },
			key,
			device,
		);
		if (
			d.snapshotId !== id ||
			d.workflowId !== workflow ||
			d.version !== version ||
			!ref(d.nativeVersionId) ||
			typeof d.nativeChecksum !== 'string' ||
			!Number.isSafeInteger(d.positionsApplied) ||
			Number(d.positionsApplied) < 1 ||
			!digest(d.stateDigest)
		)
			throw new Error('Invalid native draft save receipt.');
		return d;
	}
	async stream(
		project: string,
		workflow: string,
		id: string,
		signal: AbortSignal,
		onRevision: () => Promise<void>,
	) {
		const response = await this.transport(this.path(project, workflow, id) + '/stream', {
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: { accept: 'text/event-stream' },
			signal,
		});
		if (
			!response.ok ||
			!response.body ||
			!response.headers.get('content-type')?.includes('text/event-stream')
		)
			throw new Error('Collaboration stream unavailable.');
		const reader = response.body.getReader(),
			decoder = new TextDecoder('utf-8', { fatal: true });
		let buffer = '',
			total = 0;
		try {
			for (;;) {
				const chunk = await reader.read();
				if (chunk.done) break;
				total += chunk.value.byteLength;
				if (total > 2097152) throw new Error('Collaboration stream exceeds limit.');
				buffer += decoder.decode(chunk.value, { stream: true });
				let end: number;
				while ((end = buffer.indexOf('\n\n')) >= 0) {
					const frame = buffer.slice(0, end);
					buffer = buffer.slice(end + 2);
					const lines = frame.split('\n');
					if (
						lines.length !== 2 ||
						lines[0] !== 'event: revision' ||
						!lines[1].startsWith('data: ')
					)
						throw new Error('Invalid collaboration stream frame.');
					const value = object(JSON.parse(lines[1].slice(6)));
					if (
						!Number.isSafeInteger(value.version) ||
						!digest(value.stateDigest) ||
						!Array.isArray(value.presence) ||
						value.presence.length > 100
					)
						throw new Error('Invalid collaboration revision.');
					if (signal.aborted) return;
					await onRevision();
				}
			}
			buffer += decoder.decode();
			if (buffer) throw new Error('Incomplete collaboration stream frame.');
		} finally {
			await reader.cancel().catch(() => undefined);
			reader.releaseLock();
		}
	}
}
