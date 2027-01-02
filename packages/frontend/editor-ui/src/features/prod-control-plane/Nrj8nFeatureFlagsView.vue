<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import { verifyFlagPolicy, type SignedFlagPolicy, type PolicyTrust } from './nrj8n-flag-sdk';
type Flag = {
	id: string;
	status: 'active' | 'paused' | 'killed' | 'archived';
	version: number;
	flagKey: string;
	rolloutPercent: number;
	requiredAudiences: string[];
	algorithm: string;
	variants: Array<{ key: string; weightPercent: number }>;
};
const project = ref(''),
	flags = shallowRef<Flag[]>([]),
	selected = ref(''),
	key = ref(''),
	rollout = ref(50),
	audiences = ref(''),
	controlWeight = ref(50),
	busy = ref(false),
	error = ref(''),
	message = ref(''),
	decision = shallowRef<unknown>(null),
	local = shallowRef<unknown>(null),
	latency = ref<number | null>(null),
	confirmed = ref(false);
const current = computed(() => flags.value.find((f) => f.id === selected.value));
let g = 0,
	abort: AbortController | undefined,
	policy: Awaited<ReturnType<typeof verifyFlagPolicy>> | undefined,
	trust: PolicyTrust | undefined,
	timer: ReturnType<typeof setInterval> | undefined;
const pending = shallowRef<{
	method: 'POST' | 'PATCH';
	suffix: string;
	body: Record<string, unknown>;
	key: string;
} | null>(null);
const path = () => {
	if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(project.value) || ['.', '..'].includes(project.value))
		throw new Error('Invalid project ID.');
	return (
		'/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk/' + encodeURIComponent(project.value)
	);
};
function clearPolicy() {
	policy?.invalidate();
	policy = undefined;
	local.value = null;
	latency.value = null;
	if (timer !== undefined) clearInterval(timer);
	timer = undefined;
}
function reset() {
	g++;
	abort?.abort();
	abort = undefined;
	clearPolicy();
	trust = undefined;
	busy.value = false;
	decision.value = null;
	flags.value = [];
	selected.value = '';
	pending.value = null;
	error.value = '';
	message.value = '';
}
watch(project, reset, { flush: 'sync' });
watch(
	selected,
	() => {
		clearPolicy();
		trust = undefined;
		decision.value = null;
		confirmed.value = false;
	},
	{ flush: 'sync' },
);
window.addEventListener('offline', clearPolicy);
onBeforeUnmount(() => {
	window.removeEventListener('offline', clearPolicy);
	reset();
});
async function request(
	suffix: string,
	method: 'GET' | 'POST' | 'PATCH',
	signal: AbortSignal,
	body?: Record<string, unknown>,
	idempotencyKey?: string,
) {
	const res = await fetch(path() + suffix, {
		method,
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		signal,
		headers: {
			accept: 'application/json',
			...(body ? { 'content-type': 'application/json' } : {}),
			...(idempotencyKey ? { 'idempotency-key': idempotencyKey } : {}),
		},
		...(body ? { body: JSON.stringify({ schemaVersion: 1, ...body }) } : {}),
	});
	if (!res.ok) throw new Error('Flag request failed (HTTP ' + res.status + ').');
	const raw = await res.text();
	if (raw.length > 262144) throw new Error('Flag response too large.');
	const data = JSON.parse(raw).data;
	if (!data || data.schemaVersion !== 1) throw new Error('Invalid flag response.');
	return data;
}
function alive(gen: number) {
	if (gen !== g) throw new Error('Project scope changed.');
}
async function run(work: (gen: number, s: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	const gen = g,
		c = new AbortController();
	abort = c;
	busy.value = true;
	error.value = '';
	message.value = '';
	try {
		await work(gen, c.signal);
	} catch (e) {
		if (gen === g) {
			error.value = e instanceof Error ? e.message : 'Flag operation unavailable.';
			clearPolicy();
		}
	} finally {
		if (gen === g) {
			abort = undefined;
			busy.value = false;
		}
	}
}
async function reload(gen: number, s: AbortSignal) {
	const data = await request('', 'GET', s);
	alive(gen);
	if (
		!Array.isArray(data.items) ||
		data.items.length > 200 ||
		data.items.some(
			(f: Flag) =>
				!f.id ||
				!f.flagKey ||
				!Number.isInteger(f.version) ||
				!['active', 'paused', 'killed', 'archived'].includes(f.status),
		)
	)
		throw new Error('Invalid flag list.');
	const previous = current.value;
	flags.value = data.items;
	if (previous && current.value?.version !== previous.version) clearPolicy();
}
async function load() {
	await run(reload);
}
async function transmit(gen: number, s: AbortSignal) {
	const change = pending.value;
	if (!change) return;
	const result = await request(change.suffix, change.method, s, change.body, change.key);
	alive(gen);
	pending.value = null;
	clearPolicy();
	await reload(gen, s);
	alive(gen);
	if (change.method === 'POST') selected.value = result.id;
	message.value = 'Flag change committed.';
}
async function create() {
	if (pending.value) return;
	pending.value = {
		method: 'POST',
		suffix: '',
		key: crypto.randomUUID(),
		body: {
			flag: {
				flagKey: key.value,
				rolloutPercent: rollout.value,
				requiredAudiences: audiences.value
					.split(',')
					.map((v) => v.trim())
					.filter(Boolean),
				variants: [
					{ key: 'control', weightPercent: controlWeight.value },
					{ key: 'candidate', weightPercent: 100 - controlWeight.value },
				],
			},
		},
	};
	await run(transmit);
}
async function change(action: 'configure' | 'pause' | 'kill' | 'resume' | 'archive') {
	const f = current.value;
	if (!f || pending.value || (action === 'archive' && !confirmed.value)) return;
	pending.value = {
		method: 'PATCH',
		suffix: '/' + encodeURIComponent(f.id),
		key: crypto.randomUUID(),
		body: {
			change: {
				action,
				version: f.version,
				...(action === 'configure'
					? {
							rolloutPercent: rollout.value,
							requiredAudiences: audiences.value
								.split(',')
								.map((v) => v.trim())
								.filter(Boolean),
						}
					: {}),
			},
		},
	};
	await run(transmit);
}
async function evaluate() {
	const f = current.value;
	if (!f) return;
	await run(async (gen, s) => {
		const result = await request('/evaluate', 'POST', s, { key: f.flagKey });
		alive(gen);
		decision.value = result;
	});
}
async function issue() {
	const f = current.value;
	if (!f) return;
	clearPolicy();
	await run(async (gen, s) => {
		const result = await request('/sdk/' + encodeURIComponent(f.flagKey), 'GET', s);
		alive(gen);
		if (current.value?.id !== f.id) throw new Error('Flag selection changed.');
		if (!result.available) {
			local.value = { enabled: false, reason: 'not_available' };
			return;
		}
		const receipt = result as SignedFlagPolicy;
		if (!trust)
			trust = {
				tenantId: project.value,
				actorId: receipt.actorId,
				flagKey: f.flagKey,
				keyId: receipt.keyId,
				publicKey: receipt.publicKey,
			};
		policy = await verifyFlagPolicy(receipt, trust);
		alive(gen);
		const tick = () => {
			const start = performance.now();
			local.value = policy?.evaluate() ?? { enabled: false, reason: 'expired_or_unavailable' };
			latency.value = performance.now() - start;
			if (policy && Date.now() >= policy.expiresAt && timer !== undefined) {
				clearInterval(timer);
				timer = undefined;
			}
		};
		tick();
		timer = setInterval(tick, 250);
		message.value =
			'Signed policy expires in at most two seconds. Server evaluation remains authoritative.';
	});
}
async function discard() {
	pending.value = null;
	await load();
}
</script>
<template>
	<main class="flags">
		<h1>Feature flags and controlled rollout</h1>
		<p>
			Native project authorization, trusted role audiences, deterministic MurmurHash3 rollout and
			durable versioned kill switch.
		</p>
		<label>Project ID <input v-model="project" /></label
		><button :disabled="busy || !project" @click="load">Load flags</button>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<section>
			<label>Flag key <input v-model="key" /></label
			><label
				>Rollout percent <input v-model.number="rollout" type="number" min="0" max="100"
			/></label>
			<label
				>Control variant weight
				<input v-model.number="controlWeight" type="number" min="0" max="100"
			/></label>
			<label
				>Required native audience labels (comma separated)
				<input v-model="audiences" placeholder="project-role:project:admin"
			/></label>
			<button :disabled="busy || !project || !!pending" @click="create">Create paused flag</button>
		</section>
		<section v-if="flags.length">
			<label
				>Flag
				<select v-model="selected">
					<option value="">Choose flag</option>
					<option v-for="f in flags" :key="f.id" :value="f.id">
						{{ f.flagKey }} ({{ f.status }})
					</option>
				</select></label
			>
			<template v-if="current">
				<p>
					Version {{ current.version }} · {{ current.rolloutPercent }}% · {{ current.algorithm }}
				</p>
				<p>
					Required audiences: {{ current.requiredAudiences.join(', ') || 'All authorized members' }}
				</p>
				<div class="actions">
					<button
						:disabled="busy || !!pending || current.status === 'archived'"
						@click="change('configure')"
					>
						Configure rollout and audiences
					</button>
					<button
						:disabled="busy || !!pending || current.status === 'archived'"
						@click="change('resume')"
					>
						Resume
					</button>
					<button
						:disabled="
							busy || !!pending || current.status === 'archived' || current.status === 'killed'
						"
						@click="change('pause')"
					>
						Pause
					</button>
					<button
						:disabled="busy || !!pending || current.status === 'archived'"
						@click="change('kill')"
					>
						Emergency kill
					</button>
				</div>
				<label><input v-model="confirmed" type="checkbox" /> Permanently archive this flag</label
				><button
					:disabled="busy || !!pending || !confirmed || current.status === 'archived'"
					@click="change('archive')"
				>
					Archive flag
				</button>
				<div class="actions">
					<button :disabled="busy" @click="evaluate">Evaluate current authenticated subject</button
					><button :disabled="busy" @click="issue">Issue signed local SDK policy</button>
				</div>
				<pre v-if="decision">{{ decision }}</pre>
				<p v-if="local">
					Local decision: {{ local }} · {{ latency?.toFixed(3) }} ms (single local evaluation, not
					production SLA).
				</p>
			</template>
		</section>
		<section v-if="pending">
			<p>
				Request outcome uncertain. Retry the exact same request, or refresh before another edit.
			</p>
			<button :disabled="busy" @click="run(transmit)">Retry</button
			><button :disabled="busy" @click="discard">Discard and refresh</button>
		</section>
	</main>
</template>
<style scoped>
.flags {
	max-width: 960px;
	margin: auto;
	padding: 24px;
}
section {
	margin-block: 16px;
	padding: 12px;
	border: 1px solid var(--border-color-base);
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
[role='alert'] {
	color: var(--color-danger);
}
</style>
