<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import {
	NativeEdgeClient,
	type Backend,
	type EdgePolicy,
	type PolicyStatus,
	type EdgeResult,
	type EdgeBenchmark,
} from './nrj8n-edge-cache.api';
const client = new NativeEdgeClient(),
	project = ref(''),
	routes = ref<string[]>([]),
	policies = shallowRef<EdgePolicy[]>([]),
	selected = ref(''),
	routeRef = ref('workflow-overview'),
	backend = ref<Backend>('hybrid-edge'),
	ttl = ref(60),
	streaming = ref(true),
	requestRef = ref(''),
	samples = ref(20),
	confirmArchive = ref(false);
const result = shallowRef<EdgeResult | null>(null),
	report = shallowRef<EdgeBenchmark | null>(null),
	frames = shallowRef<unknown[]>([]),
	message = ref(''),
	error = ref(''),
	busy = ref(false);
const active = computed(() => policies.value.find((p) => p.id === selected.value));
let generation = 0,
	controller: AbortController | undefined;
const pending = shallowRef<
	| {
			kind: 'create';
			key: string;
			routeRef: string;
			backend: Backend;
			ttl: number;
			streaming: boolean;
	  }
	| { kind: 'change'; key: string; policy: EdgePolicy; status: PolicyStatus; ttl: number }
	| null
>(null);
function clear() {
	generation++;
	controller?.abort();
	controller = undefined;
	busy.value = false;
	result.value = null;
	report.value = null;
	frames.value = [];
	message.value = '';
	error.value = '';
}
function reset() {
	clear();
	policies.value = [];
	routes.value = [];
	selected.value = '';
	pending.value = null;
	requestRef.value = '';
}
watch(project, reset, { flush: 'sync' });
watch(selected, clear, { flush: 'sync' });
onBeforeUnmount(reset);
function alive(g: number) {
	if (g !== generation) throw new Error('Edge context changed.');
}
async function run(work: (g: number, signal: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	busy.value = true;
	error.value = '';
	message.value = '';
	const g = generation;
	controller = new AbortController();
	try {
		await work(g, controller.signal);
	} catch (e) {
		if (g === generation) error.value = e instanceof Error ? e.message : 'Edge operation failed.';
	} finally {
		if (g === generation) {
			busy.value = false;
			controller = undefined;
		}
	}
}
async function reload(g: number, signal: AbortSignal) {
	const loaded = await client.list(project.value, signal);
	alive(g);
	routes.value = loaded.routes;
	policies.value = loaded.items;
}
async function load() {
	await run(reload);
}
async function transmit(g: number, signal: AbortSignal) {
	const p = pending.value;
	if (!p) throw new Error('No pending request.');
	let selectedId = selected.value;
	if (p.kind === 'create')
		selectedId = await client.create(
			project.value,
			p.routeRef,
			p.backend,
			p.ttl,
			p.streaming,
			p.key,
			signal,
		);
	else await client.change(project.value, p.policy, p.status, p.ttl, p.key, signal);
	alive(g);
	pending.value = null;
	await reload(g, signal);
	alive(g);
	selected.value = selectedId;
	confirmArchive.value = false;
	message.value = 'Edge policy saved.';
}
async function create() {
	await run(async (g, signal) => {
		if (pending.value) throw new Error('Finish pending request.');
		pending.value = {
			kind: 'create',
			key: crypto.randomUUID(),
			routeRef: routeRef.value,
			backend: backend.value,
			ttl: ttl.value,
			streaming: streaming.value,
		};
		await transmit(g, signal);
	});
}
async function change(status: PolicyStatus) {
	await run(async (g, signal) => {
		if (!active.value || pending.value || (status === 'archived' && !confirmArchive.value))
			throw new Error('Select a policy and confirm archive if applicable.');
		pending.value = {
			kind: 'change',
			key: crypto.randomUUID(),
			policy: active.value,
			status,
			ttl: ttl.value,
		};
		await transmit(g, signal);
	});
}
async function retry() {
	await run(transmit);
}
async function execute() {
	await run(async (g, signal) => {
		if (!active.value) throw new Error('Select a policy.');
		const value = await client.execute(project.value, active.value.id, requestRef.value, signal);
		alive(g);
		result.value = value;
	});
}
async function benchmark() {
	await run(async (g, signal) => {
		if (!active.value) throw new Error('Select a policy.');
		const value = await client.benchmark(
			project.value,
			active.value.id,
			requestRef.value,
			samples.value,
			crypto.randomUUID(),
			signal,
		);
		alive(g);
		report.value = value;
	});
}
async function stream() {
	await run(async (g, signal) => {
		if (!active.value) throw new Error('Select a streaming policy.');
		frames.value = [];
		const count = await client.stream(
			project.value,
			active.value.id,
			requestRef.value,
			signal,
			(value) => {
				alive(g);
				frames.value = [...frames.value, value];
			},
		);
		alive(g);
		message.value = 'Stream complete: ' + count + ' verified frames.';
	});
}
function cancel() {
	controller?.abort();
}
</script>
<template>
	<section class="edge" data-test-id="nrj8n-edge-cache">
		<h1>Native edge cache &amp; streaming</h1>
		<p>
			Authorized workflow projections only. No credentials, parameters, arbitrary URLs or public
			shared CDN cache.
		</p>
		<label>Project ID <input v-model="project" :disabled="busy" autocomplete="off" /></label
		><button :disabled="busy || !!pending" @click="load">Load policies</button>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<div class="panel">
			<h2>Register a safe route</h2>
			<label
				>Route
				<select v-model="routeRef" :disabled="busy || !!pending">
					<option v-for="r in routes" :key="r">{{ r }}</option>
				</select></label
			>
			<label
				>Backend
				<select v-model="backend" :disabled="busy || !!pending">
					<option>adaptive-lru</option>
					<option>hybrid-edge</option>
					<option>redis-cluster</option>
				</select></label
			>
			<label
				>TTL seconds
				<input v-model.number="ttl" type="number" min="5" max="300" :disabled="busy || !!pending"
			/></label>
			<label
				><input v-model="streaming" type="checkbox" :disabled="busy || !!pending" /> Enable bounded
				streaming for supported route</label
			>
			<button :disabled="busy || !!pending || !routes.includes(routeRef)" @click="create">
				Register policy
			</button>
		</div>
		<label
			>Policy
			<select v-model="selected" :disabled="busy || !!pending">
				<option value="">Select</option>
				<option v-for="p in policies" :key="p.id" :value="p.id">
					{{ p.routeRef }} · {{ p.status }} v{{ p.version }}
				</option>
			</select></label
		>
		<div v-if="active" class="panel">
			<p>
				Backend {{ active.backend }} · policy TTL {{ active.ttlSeconds }} seconds · revision
				{{ active.version }}
			</p>
			<div class="row">
				<button
					:disabled="busy || !!pending || active.status === 'archived'"
					@click="change('active')"
				>
					Activate / update TTL</button
				><button
					:disabled="busy || !!pending || active.status === 'archived'"
					@click="change('bypassed')"
				>
					Bypass cache
				</button>
			</div>
			<label
				><input v-model="confirmArchive" type="checkbox" :disabled="busy || !!pending" />
				Permanently archive this policy</label
			><button
				:disabled="busy || !!pending || !confirmArchive || active.status === 'archived'"
				@click="change('archived')"
			>
				Archive policy
			</button>
			<label
				>Native workflow ID <input v-model="requestRef" :disabled="busy" autocomplete="off"
			/></label>
			<div class="row">
				<button :disabled="busy || !requestRef || active.status === 'archived'" @click="execute">
					Read safe projection</button
				><button
					:disabled="
						busy ||
						!requestRef ||
						!active.streamingEnabled ||
						active.routeRef !== 'workflow-node-index' ||
						active.status !== 'active'
					"
					@click="stream"
				>
					Stream node index</button
				><button :disabled="!busy" @click="cancel">Cancel request</button>
			</div>
			<label
				>Authorized fixture benchmark samples
				<input v-model.number="samples" type="number" min="20" max="100" :disabled="busy" /></label
			><button :disabled="busy || !requestRef || active.status !== 'active'" @click="benchmark">
				Measure cache-path P95
			</button>
		</div>
		<button v-if="pending" :disabled="busy" @click="retry">Retry exact policy mutation</button>
		<div v-if="result">
			<p>
				Source: {{ result.source }} ·
				{{ result.remoteDegraded ? 'Remote unavailable; local fallback' : 'Remote not degraded' }}
			</p>
			<pre>{{ JSON.stringify(result.value, null, 2) }}</pre>
		</div>
		<pre v-if="frames.length">{{ JSON.stringify(frames, null, 2) }}</pre>
		<div v-if="report">
			<p>
				Authorized fixture only: baseline {{ report.baselineP95.toFixed(2) }} ms · optimized
				{{ report.optimizedP95.toFixed(2) }} ms · reduction {{ report.reduction }}%
			</p>
			<p>
				40% target {{ report.slaTargetMet ? 'met' : 'not met' }} for this fixture, not a production
				SLA.
			</p>
		</div>
	</section>
</template>
<style scoped>
.edge {
	max-width: 850px;
	margin: 24px auto;
	padding: 24px;
	display: grid;
	gap: 12px;
}
.panel,
label {
	display: grid;
	gap: 8px;
}
.row {
	display: flex;
	flex-wrap: wrap;
	gap: 8px;
}
input:not([type='checkbox']),
select,
button {
	padding: 8px;
	border: 1px solid var(--color-foreground-base);
	border-radius: 4px;
}
pre {
	white-space: pre-wrap;
	overflow-wrap: anywhere;
}
</style>
