<script setup lang="ts">
import { computed, onMounted, ref, watch, onBeforeUnmount } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	createRun,
	readRun,
	pageCases,
	processBatch,
	finalize,
	reject,
	promote,
	advancePromotionQueue,
	type ShadowRun,
	type ShadowCaseDiff,
} from './nrj8n-shadow-replay.api';
const projects = useProjectsStore(),
	available = computed(() => projects.availableProjects),
	project = ref(''),
	workflow = ref(''),
	candidate = ref(''),
	threshold = ref(9500),
	runId = ref(''),
	run = ref<ShadowRun | null>(null),
	cases = ref<ShadowCaseDiff[]>([]),
	busy = ref(false),
	error = ref(''),
	notice = ref('');
let generation = 0,
	creationKey = '',
	creationRequest = '',
	promotionKey = '',
	promotionIdentity = '';
const key = () =>
	Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
		byte.toString(16).padStart(2, '0'),
	).join('');
watch([project, workflow], () => {
	generation++;
	runId.value = '';
	run.value = null;
	cases.value = [];
	busy.value = false;
	error.value = '';
	notice.value = '';
	creationKey = '';
	creationRequest = '';
	promotionKey = '';
	promotionIdentity = '';
});
watch(
	runId,
	() => {
		generation++;
		run.value = null;
		cases.value = [];
		busy.value = false;
	},
	{ flush: 'sync' },
);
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
});
async function load() {
	const p = project.value,
		w = workflow.value,
		id = runId.value,
		g = generation;
	if (!p || !w || !id) return;
	const [result, page] = await Promise.all([readRun(p, w, id), pageCases(p, w, id)]);
	if (g === generation) {
		run.value = result;
		cases.value = page;
	}
}
async function operate(work: () => Promise<void>) {
	if (busy.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	notice.value = '';
	try {
		await work();
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Shadow replay unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function create() {
	await operate(async () => {
		const p = project.value,
			w = workflow.value,
			c = candidate.value,
			t = threshold.value,
			g = generation,
			identity = JSON.stringify([p, w, c, t]);
		if (creationRequest !== identity) {
			creationRequest = identity;
			creationKey = key();
		}
		const id = await createRun(p, w, c, t, creationKey);
		if (g === generation) {
			runId.value = id;
			await load();
		}
	});
}
async function refresh() {
	await operate(load);
}
async function process() {
	await operate(async () => {
		const p = project.value,
			w = workflow.value,
			id = runId.value,
			g = generation,
			result = await processBatch(p, w, id);
		if (g === generation) {
			notice.value =
				result.processed +
				' cases measured; ' +
				result.unresolved +
				' unresolved (will require safe lookup).';
			await load();
		}
	});
}
async function complete() {
	await operate(async () => {
		const g = generation;
		await finalize(project.value, workflow.value, runId.value);
		if (g === generation) await load();
	});
}
async function rejectRun() {
	const current = run.value;
	if (!current) return;
	await operate(async () => {
		const g = generation;
		await reject(project.value, workflow.value, runId.value, current.version, key());
		if (g === generation) await load();
	});
}
async function requestPromotion() {
	const current = run.value;
	if (
		!current ||
		current.status !== 'evaluated' ||
		!current.summary?.promotionEligible ||
		!current.promotionConfigured
	)
		return;
	await operate(async () => {
		const g = generation,
			identity = current.id + ':' + current.version;
		if (promotionIdentity !== identity) {
			promotionIdentity = identity;
			promotionKey = key();
		}
		await promote(project.value, workflow.value, current.id, current.version, promotionKey);
		if (g === generation) {
			await load();
			notice.value = 'Reviewed canonical promotion requested. Deployment is not yet applied.';
		}
	});
}
async function pollPromotion() {
	await operate(async () => {
		const g = generation;
		await advancePromotionQueue(project.value);
		if (g === generation) await load();
	});
}
async function next() {
	await operate(async () => {
		const g = generation,
			after = cases.value.at(-1)?.eventId;
		if (!after) return;
		const page = await pageCases(project.value, workflow.value, runId.value, after);
		if (g === generation) {
			if (page.length) cases.value = page;
			else notice.value = 'No more measured or pending cases.';
		}
	});
}
const percentage = (n: number) => (n / 100).toFixed(2) + '%';
const compare = (base: number, candidateValue: number) =>
	base.toLocaleString() + ' → ' + candidateValue.toLocaleString();
</script>
<template>
	<section :class="$style.page" data-test-id="nrj8n-shadow-replay">
		<header>
			<h1>Shadow-mode production replay</h1>
			<p>
				Compare the last 1,000 captured production triggers against an immutable candidate. Metrics
				come from signed isolated replay receipts, not manual scores.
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
				>Candidate revision digest
				<input
					v-model="candidate"
					required
					pattern="[a-f0-9]{64}"
					maxlength="64"
					autocomplete="off"
			/></label>
			<label
				>Pass threshold (basis points)
				<input v-model.number="threshold" type="number" min="5000" max="10000" required
			/></label>
			<button :disabled="busy || !project" type="submit">Capture latest 1,000 triggers</button>
		</form>
		<div :class="$style.controls">
			<label>Existing run ID <input v-model="runId" autocomplete="off" /></label
			><button type="button" :disabled="busy || !runId" @click="refresh">Load run</button>
		</div>
		<p v-if="busy" role="status">Working…</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="notice" role="status">{{ notice }}</p>
		<section v-if="run" aria-label="Replay progress">
			<h2>Replay: {{ run.status }}</h2>
			<progress :value="run.completed" max="1000" aria-label="Measured production captures" />
			<p>{{ run.completed }} / 1,000 measured</p>
			<div :class="$style.controls">
				<button type="button" :disabled="busy || run.status !== 'running'" @click="process">
					Process next 20 (authorized worker)</button
				><button
					type="button"
					:disabled="busy || run.status !== 'running' || run.completed !== 1000"
					@click="complete"
				>
					Finalize measured comparison</button
				><button type="button" :disabled="busy || run.status !== 'evaluated'" @click="rejectRun">
					Reject candidate
				</button>
			</div>
			<section v-if="run.summary" aria-label="Measured production comparison">
				<h3>Baseline → candidate</h3>
				<dl :class="$style.summary">
					<dt>Pass rate</dt>
					<dd>{{ percentage(run.summary.passRateBps) }}</dd>
					<dt>P95 latency (ms)</dt>
					<dd>{{ compare(run.summary.baselineP95Ms, run.summary.candidateP95Ms) }}</dd>
					<dt>Cost (micros)</dt>
					<dd>{{ compare(run.summary.baselineCostMicros, run.summary.candidateCostMicros) }}</dd>
					<dt>Tokens</dt>
					<dd>{{ compare(run.summary.baselineTokens, run.summary.candidateTokens) }}</dd>
					<dt>Valid JSON</dt>
					<dd>
						{{ percentage(run.summary.baselineJsonValidityBps) }} →
						{{ percentage(run.summary.candidateJsonValidityBps) }}
					</dd>
					<dt>Quality</dt>
					<dd>
						{{ percentage(run.summary.baselineQualityBps) }} →
						{{ percentage(run.summary.candidateQualityBps) }}
					</dd>
					<dt>External / blocked writes</dt>
					<dd>{{ run.summary.externalWrites }} / {{ run.summary.blockedWrites }}</dd>
				</dl>
				<p>
					{{
						run.summary.promotionEligible
							? 'Evaluation threshold met.'
							: 'Evaluation threshold not met.'
					}}
				</p>
				<p v-if="!run.promotionConfigured">
					Canonical reviewed deployment authority is not configured.
				</p>
				<button
					v-if="
						run.promotionConfigured && run.status === 'evaluated' && run.summary.promotionEligible
					"
					type="button"
					:disabled="busy"
					@click="requestPromotion"
				>
					Request reviewed production promotion
				</button>
				<p
					v-if="run.status === 'promotion_requested' || run.status === 'promotion_queued'"
					role="status"
				>
					Promotion is pending. No deployed state is claimed until F05 returns an authenticated
					applied receipt.
				</p>
				<button
					v-if="run.status === 'promotion_requested' || run.status === 'promotion_queued'"
					type="button"
					:disabled="busy"
					@click="pollPromotion"
				>
					Advance project promotion queue (authorized worker)
				</button>
				<p v-if="run.promotion?.receiptStatus === 'applied'">
					Canonical deployment receipt applied. Production head at last verified observation:
					{{ run.promotion.currentActiveDigest ?? 'Unavailable' }}.
				</p>
			</section>
			<h3>Case-level differences</h3>
			<div :class="$style.scroll">
				<table>
					<thead>
						<tr>
							<th scope="col">Capture</th>
							<th scope="col">Latency (ms)</th>
							<th scope="col">Cost (micros)</th>
							<th scope="col">Tokens</th>
							<th scope="col">JSON valid</th>
							<th scope="col">Quality</th>
							<th scope="col">Writes</th>
						</tr>
					</thead>
					<tbody>
						<tr v-for="c in cases" :key="c.eventId">
							<th scope="row">{{ c.eventId }}</th>
							<td>
								{{ c.candidate ? compare(c.baseline.latencyMs, c.candidate.latencyMs) : 'Pending' }}
							</td>
							<td>
								{{
									c.candidate ? compare(c.baseline.costMicros, c.candidate.costMicros) : 'Pending'
								}}
							</td>
							<td>
								{{ c.candidate ? compare(c.baseline.tokens, c.candidate.tokens) : 'Pending' }}
							</td>
							<td>{{ c.baseline.jsonValid }} → {{ c.candidate?.jsonValid ?? 'Pending' }}</td>
							<td>
								{{
									c.candidate
										? percentage(c.baseline.qualityBps) + ' → ' + percentage(c.candidate.qualityBps)
										: 'Pending'
								}}
							</td>
							<td>{{ c.externalWrites ?? 'Pending' }} / {{ c.blockedWrites ?? 'Pending' }}</td>
						</tr>
					</tbody>
				</table>
			</div>
			<button type="button" :disabled="busy || cases.length < 50" @click="next">
				Next case page
			</button>
		</section>
	</section>
</template>
<style lang="scss" module>
.page {
	padding: var(--spacing-l);
	display: flex;
	flex-direction: column;
	gap: var(--spacing-m);
	color: var(--color-text-dark);
}
.controls {
	display: flex;
	flex-wrap: wrap;
	align-items: end;
	gap: var(--spacing-s);
}
.controls label {
	display: flex;
	flex-direction: column;
	gap: var(--spacing-2xs);
}
.summary {
	display: grid;
	grid-template-columns: max-content 1fr;
	gap: var(--spacing-xs);
}
.scroll {
	overflow: auto;
}
.scroll th,
.scroll td {
	padding: var(--spacing-xs);
	white-space: nowrap;
	text-align: left;
}
</style>
