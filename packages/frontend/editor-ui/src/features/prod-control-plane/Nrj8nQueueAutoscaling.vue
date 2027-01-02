<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	createQueuePolicy,
	mutateQueuePolicy,
	parseQueuePolicy,
	queueDetail,
	queueProgress,
	queues,
	validQueuePolicy,
	type QueuePolicy,
} from './nrj8n-queue-autoscaling.api';
const projects = useProjectsStore(),
	available = computed(() => projects.availableProjects),
	project = ref(''),
	items = ref<Array<{ queueName: string; policy: QueuePolicy | null }>>([]),
	cursor = ref<string | null>(null),
	selectedQueue = ref(''),
	selected = ref<QueuePolicy | null>(null),
	minWorkers = ref(1),
	maxWorkers = ref(20),
	targetJobsPerWorker = ref(25),
	busy = ref(false),
	error = ref(''),
	streamStatus = ref(''),
	confirmation = ref<'reconcile' | 'pause' | 'resume' | null>(null);
let generation = 0,
	active: EventSource | null = null,
	keyIdentity = '',
	requestKey = '',
	mounted = true;
const streamInvalid = ref(false);
function stop() {
	active?.close();
	active = null;
	streamStatus.value = '';
	streamInvalid.value = false;
}
function key(value: unknown) {
	const identity = JSON.stringify([project.value, value]);
	if (identity !== keyIdentity) {
		keyIdentity = identity;
		requestKey = crypto.randomUUID();
	}
	return requestKey;
}
watch(
	project,
	() => {
		generation++;
		stop();
		items.value = [];
		cursor.value = null;
		selectedQueue.value = '';
		selected.value = null;
		confirmation.value = null;
		busy.value = false;
		error.value = '';
		keyIdentity = '';
	},
	{ flush: 'sync' },
);
async function work(fn: (g: number) => Promise<void>) {
	if (busy.value || !project.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	try {
		await fn(g);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Queue policy unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function refresh(append = false) {
	await work(async (g) => {
		const page = await queues(project.value, append ? (cursor.value ?? undefined) : undefined);
		if (g !== generation) return;
		items.value = append
			? [
					...items.value,
					...page.items.filter(
						(item) => !items.value.some((old) => old.queueName === item.queueName),
					),
				]
			: page.items;
		cursor.value = page.nextCursor;
	});
}
function apply(row: QueuePolicy) {
	if (selected.value?.id !== row.id || row.version < selected.value.version) return;
	if (row.version !== selected.value.version || row.intent?.status === 'queued')
		confirmation.value = null;
	selected.value = row;
	items.value = items.value.map((item) =>
		item.queueName === row.queueName ? { queueName: row.queueName, policy: row } : item,
	);
}
function subscribe(row: QueuePolicy) {
	stop();
	const g = generation,
		id = row.id;
	const source = new EventSource(queueProgress(project.value, id), { withCredentials: true });
	active = source;
	streamStatus.value = 'Connecting';
	source.onopen = () => {
		if (g === generation && source === active) {
			streamStatus.value = 'Live';
			streamInvalid.value = false;
		}
	};
	source.onerror = () => {
		if (g === generation && source === active) {
			streamStatus.value = 'Reconnecting; refresh to verify current state.';
			streamInvalid.value = true;
			confirmation.value = null;
		}
	};
	source.addEventListener('progress', (event: Event) => {
		if (g !== generation || source !== active) return;
		try {
			if (!(event instanceof MessageEvent) || typeof event.data !== 'string')
				throw Error('Invalid progress.');
			apply(parseQueuePolicy(JSON.parse(event.data) as unknown, id));
		} catch {
			stop();
			streamStatus.value = 'Progress unavailable; refresh required.';
			streamInvalid.value = true;
			confirmation.value = null;
		}
	});
}
async function select(item: { queueName: string; policy: QueuePolicy | null }) {
	await work(async (g) => {
		stop();
		confirmation.value = null;
		selectedQueue.value = item.queueName;
		selected.value = null;
		keyIdentity = '';
		if (item.policy) {
			const row = await queueDetail(project.value, item.policy.id);
			if (g === generation) {
				selected.value = row;
				subscribe(row);
			}
		}
	});
}
async function create() {
	const input = {
		queueName: selectedQueue.value,
		minWorkers: minWorkers.value,
		maxWorkers: maxWorkers.value,
		targetJobsPerWorker: targetJobsPerWorker.value,
	};
	if (!validQueuePolicy(input) || selected.value) return;
	await work(async (g) => {
		const scope = project.value,
			id = await createQueuePolicy(scope, input, key(input)),
			row = await queueDetail(scope, id);
		if (g !== generation) return;
		if (row.queueName !== input.queueName) throw Error('Created queue scope mismatch.');
		selected.value = row;
		items.value = items.value.map((item) =>
			item.queueName === row.queueName ? { queueName: row.queueName, policy: row } : item,
		);
		subscribe(row);
		keyIdentity = '';
	});
}
async function mutate() {
	const row = selected.value,
		action = confirmation.value;
	if (!row || !action || streamInvalid.value || row.intent?.status === 'queued') return;
	await work(async (g) => {
		const scope = project.value;
		await mutateQueuePolicy(scope, row, action, key([row.id, row.version, action]));
		if (g !== generation) return;
		confirmation.value = null;
		keyIdentity = '';
		const refreshed = await queueDetail(scope, row.id);
		if (g === generation) apply(refreshed);
	});
}
async function refreshSelected() {
	const row = selected.value;
	if (!row) return;
	await work(async (g) => {
		const next = await queueDetail(project.value, row.id);
		if (g === generation) {
			apply(next);
			subscribe(next);
		}
	});
}
onMounted(async () => {
	try {
		await projects.getAvailableProjects();
		if (!mounted) return;
		project.value = available.value[0]?.id ?? '';
		await refresh();
	} catch {
		if (mounted) error.value = 'Unable to load projects.';
	}
});
onBeforeUnmount(() => {
	mounted = false;
	generation++;
	stop();
});
</script>
<template>
	<section :class="$style.page" data-test-id="nrj8n-queue-autoscaling">
		<header>
			<h1>Dedicated queue autoscaling</h1>
			<p>
				View and configure your assigned worker queues. Reconciliation reads actual queue and
				deployment state. A worker applies changes only after current scope and deployment CAS
				checks.
			</p>
		</header>
		<form :class="$style.controls" @submit.prevent="refresh()">
			<label
				>Workspace
				<select v-model="project" required>
					<option value="" disabled>Select workspace</option>
					<option v-for="item in available" :key="item.id" :value="item.id">{{ item.name }}</option>
				</select></label
			>
			<button type="submit" :disabled="busy || !project">Load queues</button>
		</form>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="busy" role="status">Working…</p>
		<p v-if="!items.length && !busy">
			No assigned queues in this page. A deployment must first be configured by the operator.
		</p>
		<ul :class="$style.stack">
			<li v-for="item in items" :key="item.queueName">
				<button type="button" :disabled="busy" @click="select(item)">{{ item.queueName }}</button>
				{{ item.policy?.status ?? 'No policy' }}
			</li>
		</ul>
		<button v-if="cursor" type="button" :disabled="busy" @click="refresh(true)">Next page</button>
		<form v-if="selectedQueue && !selected" :class="$style.stack" @submit.prevent="create">
			<h2>Create policy for {{ selectedQueue }}</h2>
			<label
				>Minimum workers
				<input v-model.number="minWorkers" type="number" min="1" max="500" required
			/></label>
			<label
				>Maximum workers
				<input v-model.number="maxWorkers" type="number" :min="minWorkers" max="1000" required
			/></label>
			<label
				>Target jobs per worker
				<input v-model.number="targetJobsPerWorker" type="number" min="1" max="1000" required
			/></label>
			<p>
				Deployment authorization, actual ready state and safe drain policy can prevent a scale
				operation even within these limits.
			</p>
			<button type="submit" :disabled="busy">Create bounded policy</button>
		</form>
		<section v-if="selected" :class="$style.stack" aria-label="Queue policy details">
			<h2>{{ selected.queueName }}</h2>
			<p>{{ selected.status }} · version {{ selected.version }} · {{ streamStatus }}</p>
			<p>
				Requested bounds: {{ selected.policy.minWorkers }}–{{ selected.policy.maxWorkers }} ·
				{{ selected.policy.targetJobsPerWorker }} jobs per worker
			</p>
			<p>
				Last decision:
				{{ selected.policy.lastDecision?.reason ?? 'No verified telemetry decision' }}. Desired
				count: {{ selected.policy.lastDecision?.desiredWorkers ?? 'No change' }}
			</p>
			<p>
				Query memory:
				{{
					selected.policy.lastDecision?.memoryPressure === null || !selected.policy.lastDecision
						? 'No measured evidence'
						: selected.policy.lastDecision.memoryPressure
							? 'Pressure observed'
							: 'Within ceiling'
				}}
			</p>
			<p v-if="selected.intent">
				Intent {{ selected.intent.status }}: {{ selected.intent.expectedWorkers }} →
				{{ selected.intent.desiredWorkers }}. Applied means Kubernetes accepted desired replicas,
				not that new workers are ready.
			</p>
			<div :class="$style.controls">
				<button type="button" :disabled="busy" @click="refreshSelected">Refresh details</button>
				<button
					type="button"
					:disabled="
						busy ||
						streamInvalid ||
						selected.status === 'paused' ||
						selected.intent?.status === 'queued'
					"
					@click="confirmation = 'reconcile'"
				>
					Reconcile queue
				</button>
				<button
					type="button"
					:disabled="busy || streamInvalid || selected.intent?.status === 'queued'"
					@click="confirmation = selected.status === 'paused' ? 'resume' : 'pause'"
				>
					{{ selected.status === 'paused' ? 'Resume policy' : 'Pause policy' }}
				</button>
			</div>
			<form
				v-if="confirmation && selected.intent?.status !== 'queued'"
				:class="$style.controls"
				@submit.prevent="mutate"
			>
				<p>Confirm {{ confirmation }}. Reconciliation may queue a real worker capacity change.</p>
				<button type="submit" :disabled="busy">Confirm</button
				><button type="button" @click="confirmation = null">Go back</button>
			</form>
		</section>
	</section>
</template>
<style module lang="scss">
.page {
	display: grid;
	gap: var(--spacing--lg);
	max-width: 66rem;
	margin: auto;
	padding: var(--spacing--xl);
}
.controls {
	display: flex;
	flex-wrap: wrap;
	gap: var(--spacing--md);
	align-items: end;
}
.controls label,
.stack {
	display: grid;
	gap: var(--spacing--sm);
}
</style>
