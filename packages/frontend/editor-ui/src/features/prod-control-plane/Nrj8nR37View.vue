<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import {
	NativeR37Client,
	httpsOrigin,
	type Grant,
	type GrantInput,
	type GrantStatus,
	type Token,
	type Series,
} from './nrj8n-r37.api';
const api = new NativeR37Client(),
	project = ref(''),
	grants = shallowRef<Grant[]>([]),
	selected = ref(''),
	name = ref(''),
	dataset = ref(''),
	origins = ref(''),
	widgets = ref(''),
	cron = ref('0 */6 * * *'),
	ttl = ref(300),
	confirmed = ref(false),
	token = shallowRef<Token | null>(null),
	series = shallowRef<Series | null>(null),
	latency = ref<number | null>(null),
	widget = ref(''),
	busy = ref(false),
	error = ref(''),
	message = ref('');
const grant = computed(() => grants.value.find((g) => g.id === selected.value));
const nativeOrigin = () => {
	try {
		return httpsOrigin(window.location.origin);
	} catch {
		return '';
	}
};
let generation = 0,
	controller: AbortController | undefined;
const pending = shallowRef<
	| { kind: 'create'; input: GrantInput; key: string }
	| { kind: 'change'; grant: Grant; status: GrantStatus; rotate: boolean; key: string }
	| null
>(null);
function clearToken() {
	token.value = null;
	series.value = null;
	latency.value = null;
	widget.value = '';
	confirmed.value = false;
}
function reset() {
	generation++;
	controller?.abort();
	controller = undefined;
	busy.value = false;
	error.value = '';
	message.value = '';
	clearToken();
}
watch(
	project,
	() => {
		reset();
		selected.value = '';
		grants.value = [];
		pending.value = null;
	},
	{ flush: 'sync' },
);
watch(selected, clearToken, { flush: 'sync' });
onBeforeUnmount(reset);
function alive(g: number) {
	if (g !== generation) throw new Error('R37 context changed.');
}
async function run(work: (g: number, s: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	const g = generation,
		abort = new AbortController();
	controller = abort;
	busy.value = true;
	error.value = '';
	message.value = '';
	try {
		await work(g, abort.signal);
	} catch (e) {
		if (g === generation) {
			error.value = e instanceof Error ? e.message : 'R37 request unavailable.';
			series.value = null;
			latency.value = null;
		}
	} finally {
		if (g === generation) {
			busy.value = false;
			controller = undefined;
		}
	}
}
async function reload(g: number, s: AbortSignal) {
	const loaded = await api.list(project.value, s);
	alive(g);
	const before = grant.value;
	grants.value = loaded;
	if (before && grant.value?.version !== before.version) clearToken();
}
async function open() {
	await run(reload);
}
async function transmit(g: number, s: AbortSignal) {
	const p = pending.value;
	if (!p) return;
	if (p.kind === 'create') {
		const id = await api.create(project.value, p.input, p.key, s);
		alive(g);
		await reload(g, s);
		alive(g);
		selected.value = id;
	} else {
		await api.change(project.value, p.grant, p.status, p.rotate, p.key, s);
		alive(g);
		clearToken();
		await reload(g, s);
		alive(g);
	}
	pending.value = null;
	message.value = 'Grant change committed.';
}
async function create() {
	await run(async (g, s) => {
		if (pending.value) throw new Error('Resolve the pending request first.');
		const originList = origins.value.split(',').map((v) => httpsOrigin(v.trim())),
			widgetList = widgets.value.split(',').map((v) => v.trim());
		pending.value = {
			kind: 'create',
			key: crypto.randomUUID(),
			input: {
				dashboardName: name.value,
				datasetId: dataset.value,
				allowedOrigins: originList,
				widgetSlugs: widgetList,
				embedTtlSeconds: ttl.value,
				refreshCron: cron.value,
			},
		};
		await transmit(g, s);
	});
}
async function change(status: GrantStatus, rotate = false) {
	const current = grant.value;
	if (!current || pending.value || (status === 'revoked' && !confirmed.value)) return;
	pending.value = { kind: 'change', grant: current, status, rotate, key: crypto.randomUUID() };
	await run(transmit);
}
async function discard() {
	pending.value = null;
	await open();
}
async function render() {
	const current = grant.value;
	if (!current || !widget.value) return;
	const origin = nativeOrigin();
	if (!origin || !current.allowedOrigins.includes(origin)) {
		error.value =
			'This HTTPS deployment origin must be included in the grant to render a native widget.';
		return;
	}
	await run(async (g, s) => {
		const currentToken = token.value;
		const next =
			currentToken && Date.parse(currentToken.expiresAt) > Date.now() + 5000
				? currentToken
				: await api.token(project.value, current, origin, s);
		alive(g);
		if (grant.value?.id !== current.id || grant.value.version !== current.version)
			throw new Error('Grant changed.');
		token.value = next;
		const rendered = await api.widget(project.value, current, next, widget.value, s);
		alive(g);
		if (grant.value?.id !== current.id || grant.value.version !== current.version)
			throw new Error('Grant changed.');
		series.value = rendered.series;
		latency.value = rendered.gatewayLatencyMs;
		message.value = 'Live authorized R37 widget data.';
	});
}
</script>
<template>
	<main class="r37">
		<h1>Embedded analytics and executive dashboards</h1>
		<p>
			Manage tenant-scoped grants, short-lived RS256 tokens, refresh schedules and live R37 series.
			An unconfigured or unavailable provider returns no invented data.
		</p>
		<label>Project ID <input v-model="project" autocomplete="off" /></label>
		<button :disabled="busy || !project" @click="open">Load grants</button>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<section class="panel">
			<h2>Create a dashboard grant</h2>
			<label>Dashboard name <input v-model="name" maxlength="128" /></label>
			<label>R37 dataset ID <input v-model="dataset" maxlength="128" /></label>
			<label>Allowed HTTPS origins, comma separated <input v-model="origins" /></label>
			<label>Widget slugs, comma separated <input v-model="widgets" /></label>
			<label>UTC refresh cron <input v-model="cron" /></label>
			<label
				>Token TTL (60–900 seconds) <input v-model.number="ttl" type="number" min="60" max="900"
			/></label>
			<button :disabled="busy || !project || !!pending" @click="create">Create grant</button>
		</section>
		<section v-if="grants.length" class="panel">
			<h2>Existing grants</h2>
			<select v-model="selected">
				<option value="">Choose grant</option>
				<option v-for="g in grants" :key="g.id" :value="g.id">
					{{ g.dashboardName }} ({{ g.status }})
				</option>
			</select>
			<template v-if="grant">
				<p>
					Dataset: {{ grant.datasetId }} · version {{ grant.version }} · UTC refresh
					{{ grant.refreshCron }}
				</p>
				<p>Allowed origins: {{ grant.allowedOrigins.join(', ') }}</p>
				<div class="actions">
					<button
						:disabled="busy || !!pending || grant.status === 'revoked'"
						@click="change('active')"
					>
						Activate with R37 authorization
					</button>
					<button
						:disabled="busy || !!pending || grant.status === 'revoked'"
						@click="change('paused')"
					>
						Pause
					</button>
					<button
						:disabled="busy || !!pending || grant.status !== 'active'"
						@click="change('active', true)"
					>
						Rotate tokens
					</button>
				</div>
				<label><input v-model="confirmed" type="checkbox" /> Permanently revoke this grant</label>
				<button
					:disabled="busy || !!pending || !confirmed || grant.status === 'revoked'"
					@click="change('revoked')"
				>
					Revoke grant
				</button>
				<h3>Live widget</h3>
				<p v-if="!grant.embedAvailable">R37 grant is paused, revoked or provider not configured.</p>
				<label
					>Widget
					<select v-model="widget">
						<option value="">Choose widget</option>
						<option v-for="w in grant.widgetSlugs" :key="w" :value="w">{{ w }}</option>
					</select></label
				>
				<button
					:disabled="busy || !widget || grant.status !== 'active' || !grant.embedAvailable"
					@click="render"
				>
					Render live authorized series
				</button>
				<p v-if="token">Short-lived session expires {{ token.expiresAt }}.</p>
				<p v-if="latency !== null">Measured gateway call: {{ latency }} ms. Not a P95 benchmark.</p>
				<table v-if="series">
					<thead>
						<tr>
							<th>Label</th>
							<th>Value</th>
						</tr>
					</thead>
					<tbody>
						<tr v-for="(point, i) in series.points" :key="i">
							<td>{{ point.label }}</td>
							<td>{{ point.value }}</td>
						</tr>
					</tbody>
				</table>
				<p v-if="series && !series.points.length">R37 returned an empty series.</p>
			</template>
		</section>
		<section v-if="pending">
			<p>
				Grant request outcome is uncertain. Retry the same idempotent request or reload before
				beginning another.
			</p>
			<button :disabled="busy" @click="run(transmit)">Retry</button
			><button :disabled="busy" @click="discard">Discard and reload</button>
		</section>
	</main>
</template>
<style scoped>
.r37 {
	padding: 24px;
	max-width: 960px;
	margin: auto;
}
.panel {
	border: 1px solid var(--border-color-base);
	padding: 16px;
	margin-block: 16px;
}
label {
	display: flex;
	flex-direction: column;
	margin-block: 6px;
}
button,
input,
select {
	padding: 8px;
}
.actions {
	display: flex;
	gap: 8px;
	flex-wrap: wrap;
}
table {
	width: 100%;
	text-align: left;
}
th,
td {
	padding: 8px;
	border-bottom: 1px solid var(--border-color-base);
}
[role='alert'] {
	color: var(--color-danger);
}
</style>
