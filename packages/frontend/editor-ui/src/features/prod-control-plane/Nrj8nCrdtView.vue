<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import {
	NativeCrdtClient,
	effectivePosition,
	makeEdit,
	position,
	type Collaboration,
	type Device,
	type Edit,
} from './nrj8n-crdt.api';

const client = new NativeCrdtClient(),
	project = ref(''),
	workflow = ref(''),
	data = shallowRef<Collaboration | null>(null),
	device = shallowRef<Device | null>(null),
	node = ref(''),
	x = ref(0),
	y = ref(0),
	busy = ref(false),
	streaming = ref(false),
	error = ref(''),
	message = ref(''),
	confirmed = ref(false);
const selected = computed(() =>
	data.value && node.value ? effectivePosition(data.value, node.value) : null,
);
const conflicts = computed(
	() => data.value?.snapshot?.state.registers.filter((r) => r.values.length > 1) ?? [],
);
const active = computed(() => data.value?.snapshot?.status === 'active');
const pending = shallowRef<
	| { kind: 'edit'; key: string; id: string; operation: Edit }
	| { kind: 'save'; key: string; id: string; version: number; checksum: string }
	| null
>(null);
let generation = 0,
	readCounter = 0,
	operation: AbortController | undefined,
	stream: AbortController | undefined;
let reconnect: ReturnType<typeof setTimeout> | undefined,
	heartbeat: ReturnType<typeof setInterval> | undefined;
let createKey = '',
	joinKey = '';
function cancelStream() {
	stream?.abort();
	stream = undefined;
	streaming.value = false;
	if (reconnect !== undefined) clearTimeout(reconnect);
	reconnect = undefined;
	if (heartbeat !== undefined) clearInterval(heartbeat);
	heartbeat = undefined;
}
function reset() {
	generation++;
	readCounter++;
	operation?.abort();
	operation = undefined;
	cancelStream();
	data.value = null;
	device.value = null;
	node.value = '';
	x.value = 0;
	y.value = 0;
	pending.value = null;
	createKey = '';
	joinKey = '';
	error.value = '';
	message.value = '';
	busy.value = false;
	confirmed.value = false;
}
watch([project, workflow], reset, { flush: 'sync' });
onBeforeUnmount(reset);
watch(
	node,
	() => {
		const current = selected.value?.value;
		if (current) {
			x.value = current[0];
			y.value = current[1];
		}
		confirmed.value = false;
	},
	{ flush: 'sync' },
);
function ensure(g: number) {
	if (g !== generation) throw new Error('Collaboration context changed.');
}
async function refresh(g: number, signal: AbortSignal) {
	const next = ++readCounter,
		result = await client.read(project.value, workflow.value, signal);
	ensure(g);
	if (next !== readCounter) return;
	if (data.value?.snapshot && result.snapshot?.id !== data.value.snapshot.id) {
		device.value = null;
		pending.value = null;
	}
	data.value = result;
	if (!result.baseline.nodes.some((n) => n.id === node.value))
		node.value = result.baseline.nodes[0]?.id ?? '';
}
async function run(work: (g: number, signal: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	busy.value = true;
	error.value = '';
	message.value = '';
	const g = generation,
		abort = new AbortController();
	operation = abort;
	try {
		await work(g, abort.signal);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Collaboration operation failed.';
	} finally {
		if (g === generation) {
			busy.value = false;
			operation = undefined;
		}
	}
}
function startStream(g: number) {
	cancelStream();
	const id = data.value?.snapshot?.id;
	if (!id || data.value?.snapshot?.status === 'archived' || g !== generation) return;
	const abort = new AbortController();
	stream = abort;
	streaming.value = true;
	void client
		.stream(
			project.value,
			workflow.value,
			id,
			abort.signal,
			async () => await refresh(g, abort.signal),
		)
		.then(() => {
			if (g === generation && !abort.signal.aborted) {
				streaming.value = false;
				if (data.value?.snapshot?.status !== 'archived')
					reconnect = setTimeout(() => startStream(g), 300);
				else cancelStream();
			}
		})
		.catch((e) => {
			if (g === generation && !abort.signal.aborted) {
				error.value = e instanceof Error ? e.message : 'Live updates disconnected.';
				streaming.value = false;
				cancelStream();
			}
		});
	heartbeat = setInterval(() => {
		const d = device.value;
		if (
			!d ||
			!node.value ||
			!position([x.value, y.value]) ||
			abort.signal.aborted ||
			g !== generation
		)
			return;
		void client
			.heartbeat(
				project.value,
				workflow.value,
				id,
				d,
				{ x: x.value, y: y.value, nodeId: node.value },
				abort.signal,
			)
			.catch(() => {
				if (g === generation && !abort.signal.aborted)
					message.value = 'Presence expired. Rejoin the session to continue.';
			});
	}, 10000);
}
async function openDocument() {
	await run(async (g, s) => {
		await refresh(g, s);
		ensure(g);
		startStream(g);
	});
}
async function createDocument() {
	await run(async (g, s) => {
		createKey ||= crypto.randomUUID();
		await client.create(project.value, workflow.value, createKey, s);
		ensure(g);
		await refresh(g, s);
		ensure(g);
		startStream(g);
		message.value = 'Collaboration document created.';
	});
}
function localDeviceKey(id: string) {
	const storageKey = 'nrj8n-f22-join:' + id;
	try {
		let k = sessionStorage.getItem(storageKey);
		if (!k) {
			k = crypto.randomUUID();
			sessionStorage.setItem(storageKey, k);
		}
		return k;
	} catch {
		return crypto.randomUUID();
	}
}
async function joinDocument() {
	await run(async (g, s) => {
		const snapshot = data.value?.snapshot;
		if (!snapshot) return;
		joinKey ||= localDeviceKey(snapshot.id);
		// The token stays in memory. The nonsecret, tab-local join key only makes
		// retries/reloads preserve the server-derived durable client clock.
		const result = await client.join(project.value, workflow.value, snapshot.id, joinKey, s);
		ensure(g);
		device.value = result;
		const cursor =
			node.value && position([x.value, y.value])
				? { x: x.value, y: y.value, nodeId: node.value }
				: { x: 0, y: 0 };
		await client.heartbeat(project.value, workflow.value, snapshot.id, result, cursor, s);
		await refresh(g, s);
		ensure(g);
		startStream(g);
		message.value = 'Joined collaboration.';
	});
}
async function transmit(g: number, s: AbortSignal) {
	const d = device.value,
		p = pending.value;
	if (!p || !d) return;
	if (p.kind === 'edit')
		await client.apply(project.value, workflow.value, p.id, d, p.operation, p.key, s);
	else await client.save(project.value, workflow.value, p.id, d, p.version, p.checksum, p.key, s);
	ensure(g);
	pending.value = null;
	confirmed.value = false;
	await refresh(g, s);
	ensure(g);
	message.value =
		p.kind === 'edit'
			? 'Position edit committed to collaboration journal.'
			: 'Resolved positions saved to native workflow draft. No version published.';
}
async function edit(clear = false) {
	const snapshot = data.value?.snapshot,
		d = device.value;
	if (!snapshot || !d || pending.value) return;
	await run(async (g, s) => {
		const value = clear ? null : ([x.value, y.value] as [number, number]);
		const operation = makeEdit(snapshot, d, node.value, value);
		pending.value = { kind: 'edit', key: crypto.randomUUID(), id: snapshot.id, operation };
		await transmit(g, s);
	});
}
async function saveDraft() {
	const current = data.value,
		snapshot = current?.snapshot;
	if (
		!current ||
		!snapshot ||
		!device.value ||
		pending.value ||
		!confirmed.value ||
		conflicts.value.length
	)
		return;
	pending.value = {
		kind: 'save',
		key: crypto.randomUUID(),
		id: snapshot.id,
		version: snapshot.version,
		checksum: current.baseline.checksum,
	};
	await run(transmit);
}
async function retry() {
	await run(transmit);
}
async function discard() {
	pending.value = null;
	confirmed.value = false;
	await openDocument();
}
</script>

<template>
	<main class="collab">
		<h1>Workflow multiplayer layout collaboration</h1>
		<p>
			Native causal register protocol. Position edits are durable, conflicts are explicit, and the
			native workflow draft is saved only when you confirm. This is not a Yjs wire-compatible
			editor.
		</p>
		<div class="row">
			<label>Project ID <input v-model="project" autocomplete="off" /></label>
			<label>Workflow ID <input v-model="workflow" autocomplete="off" /></label>
			<button :disabled="busy || !project || !workflow" @click="openDocument">
				Open / refresh
			</button>
		</div>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<template v-if="data">
			<p>Native draft: {{ data.baseline.versionId }} · {{ data.baseline.nodes.length }} nodes</p>
			<button v-if="!data.snapshot" :disabled="busy" @click="createDocument">
				Create collaboration document
			</button>
			<template v-else>
				<p>
					Revision {{ data.snapshot.version }} · {{ data.snapshot.status }} ·
					{{ data.presence }} active collaborators ·
					{{ streaming ? 'Live updates' : 'Disconnected' }}
				</p>
				<button :disabled="busy || data.snapshot.status === 'archived'" @click="joinDocument">
					{{ device ? 'Renew device session' : 'Join collaboration' }}
				</button>
				<div class="row">
					<label
						>Workflow node
						<select v-model="node">
							<option v-for="n in data.baseline.nodes" :key="n.id" :value="n.id">{{ n.id }}</option>
						</select>
					</label>
					<label>X <input v-model.number="x" type="number" min="-1000000" max="1000000" /></label>
					<label>Y <input v-model.number="y" type="number" min="-1000000" max="1000000" /></label>
				</div>
				<p v-if="selected?.value">Current position: {{ selected.value.join(', ') }}</p>
				<p v-if="selected?.conflict" role="alert">
					Concurrent values exist. Review them below and explicitly resolve with new coordinates.
				</p>
				<ul v-if="conflicts.length">
					<li v-for="conflict in conflicts" :key="conflict.nodeId">
						{{ conflict.nodeId }}
						<ul>
							<li v-for="v in conflict.values" :key="v.clientId + ':' + v.seq">
								{{ v.kind === 'delete' ? 'Remove override' : v.value?.join(', ') }} (clock
								{{ v.seq }})
							</li>
						</ul>
					</li>
				</ul>
				<div class="row">
					<button :disabled="busy || !active || !device || !node || !!pending" @click="edit()">
						{{
							selected?.conflict
								? 'Resolve conflict with these coordinates'
								: 'Commit position edit'
						}}
					</button>
					<button :disabled="busy || !active || !device || !node || !!pending" @click="edit(true)">
						Remove position override
					</button>
				</div>
				<section v-if="pending">
					<p>
						Request outcome not confirmed. Retry the exact same idempotent request, or refresh
						before a new edit.
					</p>
					<button :disabled="busy || !device" @click="retry">Retry request</button>
					<button :disabled="busy" @click="discard">Discard pending request and refresh</button>
				</section>
				<label
					><input v-model="confirmed" type="checkbox" /> Apply all resolved position edits to the
					native workflow draft. This does not publish or activate it.</label
				>
				<button
					:disabled="!confirmed || busy || !active || !device || !!pending || !!conflicts.length"
					@click="saveDraft"
				>
					Save native draft
				</button>
			</template>
		</template>
	</main>
</template>

<style scoped>
.collab {
	padding: 24px;
	max-width: 960px;
	margin: auto;
}
.row {
	display: flex;
	flex-wrap: wrap;
	align-items: end;
	gap: 12px;
	margin-block: 16px;
}
label {
	display: flex;
	flex-direction: column;
	gap: 4px;
	margin-block: 4px;
}
input,
select,
button {
	padding: 8px;
}
[role='alert'] {
	color: var(--color-danger);
}
</style>
