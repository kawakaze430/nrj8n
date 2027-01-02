<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	capture,
	timeline,
	fork,
	verifyRecorded,
	type ReplayTimeline,
	type ReplayMetrics,
} from './nrj8n-cached-replay.api';
const projects = useProjectsStore(),
	available = computed(() => projects.availableProjects);
const project = ref(''),
	workflow = ref(''),
	execution = ref(''),
	snapshotId = ref(''),
	version = ref<number | '' | undefined>(),
	fromStep = ref(0),
	patchText = ref(''),
	current = ref<ReplayTimeline | null>(null),
	metrics = ref<ReplayMetrics | null>(null),
	busy = ref(false),
	error = ref('');
let generation = 0,
	captureIdentity = '',
	captureKey = '',
	forkIdentity = '',
	forkKey = '';
const scope = () => ({
	project: project.value,
	workflow: workflow.value,
	execution: execution.value,
});
const key = () =>
	Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
		b.toString(16).padStart(2, '0'),
	).join('');
function reset() {
	generation++;
	busy.value = false;
	error.value = '';
	current.value = null;
	metrics.value = null;
	version.value = undefined;
	patchText.value = '';
	forkIdentity = '';
	forkKey = '';
}
watch(
	[project, workflow, execution],
	() => {
		reset();
		snapshotId.value = '';
		captureIdentity = '';
		captureKey = '';
	},
	{ flush: 'sync' },
);
watch(snapshotId, reset, { flush: 'sync' });
onMounted(async () => {
	try {
		await projects.getAvailableProjects();
		project.value = available.value[0]?.id ?? '';
	} catch {
		error.value = 'Unable to load native workspaces.';
	}
});
onBeforeUnmount(() => {
	generation++;
	patchText.value = '';
});
async function operate(work: (g: number) => Promise<void>) {
	if (busy.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	metrics.value = null;
	try {
		await work(g);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Cached replay unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function load(g: number, requested?: number) {
	const result = await timeline(scope(), snapshotId.value, requested);
	if (g === generation) {
		current.value = result;
		version.value = result.version;
		fromStep.value = result.fromStep;
	}
}
async function create() {
	await operate(async (g) => {
		const s = scope(),
			step = fromStep.value,
			identity = JSON.stringify([s, step]);
		if (identity !== captureIdentity) {
			captureIdentity = identity;
			captureKey = key();
		}
		const id = await capture(s, step, captureKey);
		if (g === generation) {
			if (snapshotId.value === id) await load(g, 1);
			else {
				snapshotId.value = id;
				await operate(async (next) => await load(next, 1));
			}
		}
	});
}
async function refresh() {
	await operate(async (g) => await load(g, version.value === '' ? undefined : version.value));
}
async function makeFork() {
	const selected = current.value;
	if (!selected) return;
	await operate(async (g) => {
		let value: unknown = undefined;
		if (patchText.value.trim()) value = JSON.parse(patchText.value) as unknown;
		const identity = JSON.stringify([selected.id, selected.version, fromStep.value, value]);
		if (identity !== forkIdentity) {
			forkIdentity = identity;
			forkKey = key();
		}
		const revision = await fork(scope(), selected, fromStep.value, value, forkKey);
		if (g === generation) {
			patchText.value = '';
			await load(g, revision);
		}
	});
}
async function replay() {
	const selected = current.value;
	if (!selected || selected.patched) return;
	await operate(async (g) => {
		const result = await verifyRecorded(scope(), selected);
		if (g === generation) metrics.value = result;
	});
}
</script>
<template>
	<section :class="$style.page" data-test-id="nrj8n-cached-replay">
		<header>
			<h1>Cached execution time-travel debugger</h1>
			<p>
				Capture an authenticated completed F41 journal and its exact R38 trace. Cached replay cannot
				call a live model or external tool.
			</p>
		</header>
		<form :class="$style.controls" @submit.prevent="create">
			<label
				>Workspace
				<select v-model="project" required>
					<option value="" disabled>Select workspace</option>
					<option v-for="p in available" :key="p.id" :value="p.id">{{ p.name }}</option>
				</select></label
			>
			<label
				>Workflow ID <input v-model="workflow" required maxlength="160" autocomplete="off"
			/></label>
			<label
				>Execution ID <input v-model="execution" required maxlength="160" autocomplete="off"
			/></label>
			<label
				>Starting step <input v-model.number="fromStep" type="number" min="0" max="99" required
			/></label>
			<button type="submit" :disabled="busy || !project">Capture immutable trace</button>
		</form>
		<form :class="$style.controls" @submit.prevent="refresh">
			<label
				>Snapshot ID <input v-model="snapshotId" maxlength="36" required autocomplete="off"
			/></label>
			<label
				>Historical version (blank for latest)
				<input v-model.number="version" type="number" min="1" placeholder="Latest"
			/></label>
			<button type="submit" :disabled="busy || !snapshotId">Load timeline</button>
		</form>
		<p v-if="busy" role="status">Working…</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<section v-if="current" aria-label="Verified execution timeline">
			<h2>Snapshot revision {{ current.version }}</h2>
			<p>
				{{ current.frames.length }} verified checkpoints; start at {{ current.fromStep }}. Private
				prompt, tool response and patch contents are never displayed.
			</p>
			<ol :class="$style.timeline" start="0">
				<li v-for="step in current.frames" :key="step.stepIndex">
					<button type="button" :disabled="busy" @click="fromStep = step.stepIndex">
						Step {{ step.stepIndex }}: {{ step.nodeId }}
					</button>
					{{ step.kind }} · {{ step.providerId }}
				</li>
			</ol>
			<form :class="$style.controls" @submit.prevent="makeFork">
				<label
					>Fork from step
					<input
						v-model.number="fromStep"
						type="number"
						min="0"
						:max="current.frames.length - 1"
						required
				/></label>
				<label
					>Optional node state patch (JSON)
					<textarea v-model="patchText" maxlength="65536" autocomplete="off" />
				</label>
				<button type="submit" :disabled="busy">Create immutable fork</button>
			</form>
			<p v-if="current.patched">
				Patched state is saved. Patched downstream execution requires a deterministic runtime
				adapter; original cached requests would not prove a patched replay.
			</p>
			<button v-else type="button" :disabled="busy" @click="replay">
				Verify original cached replay
			</button>
			<p v-if="metrics" role="status">
				{{ metrics.cachedReads }} cached reads; {{ metrics.liveCalls }} live calls;
				{{ metrics.replayMs.toFixed(2) }} ms cache replay.
			</p>
		</section>
	</section>
</template>
<style module lang="scss">
.page {
	padding: var(--spacing--xl);
	max-width: 64rem;
	margin: auto;
	display: grid;
	gap: var(--spacing--lg);
}
.controls {
	display: flex;
	flex-wrap: wrap;
	gap: var(--spacing--md);
	align-items: end;
}
.controls label {
	display: grid;
	gap: var(--spacing--2xs);
}
.timeline {
	max-height: 26rem;
	overflow: auto;
	display: grid;
	gap: var(--spacing--xs);
	padding: var(--spacing--md);
}
</style>
