<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import {
	loadTopologyUi,
	queueTopologyProposal,
	rejectTopologyProposal,
	createTopologySchedule,
	updateTopologySchedule,
	formatProjectedUsd,
	type TopologyUiProposal,
	type TopologyUiSchedule,
} from './nrj8n-topology-advisor.api';
const projectId = ref(''),
	workflowId = ref(''),
	profileRef = ref(''),
	cadence = ref(1440),
	proposals = ref<TopologyUiProposal[]>([]),
	schedules = ref<TopologyUiSchedule[]>([]),
	busy = ref(false),
	notice = ref(''),
	error = ref('');
const scope = computed(() => ({
	projectId: projectId.value.trim(),
	workflowId: workflowId.value.trim(),
}));
let controller: AbortController | undefined,
	generation = 0,
	createKey = '',
	scheduleKey = '';
const actionKeys = new Map<string, string>();
function keyFor(id: string) {
	let key = actionKeys.get(id);
	if (!key) {
		key = crypto.randomUUID();
		actionKeys.set(id, key);
	}
	return key;
}
function clear() {
	controller?.abort();
	controller = undefined;
	generation++;
	proposals.value = [];
	schedules.value = [];
	error.value = '';
	notice.value = '';
	busy.value = false;
	createKey = '';
	scheduleKey = '';
	actionKeys.clear();
}
watch([projectId, workflowId], clear, { flush: 'sync' });
watch(
	[profileRef, cadence],
	() => {
		createKey = '';
		scheduleKey = '';
	},
	{ flush: 'sync' },
);
onBeforeUnmount(clear);
async function work(fn: (s: typeof scope.value, signal: AbortSignal) => Promise<string>) {
	controller?.abort();
	const c = new AbortController(),
		current = ++generation,
		s = scope.value;
	controller = c;
	busy.value = true;
	error.value = '';
	notice.value = '';
	try {
		const message = await fn(s, c.signal),
			snapshot = await loadTopologyUi(s, c.signal);
		if (generation === current && !c.signal.aborted) {
			proposals.value = snapshot.proposals;
			schedules.value = snapshot.schedules;
			notice.value = message;
		}
	} catch (e) {
		if (generation === current && !c.signal.aborted)
			error.value = e instanceof Error ? e.message : 'Native topology request failed.';
	} finally {
		if (generation === current) busy.value = false;
	}
}
async function refresh() {
	await work(async () => await Promise.resolve('Latest native evidence loaded.'));
}
async function queue() {
	createKey ||= crypto.randomUUID();
	const key = createKey;
	await work(async (s, signal) => {
		await queueTopologyProposal(s, profileRef.value.trim(), key, signal);
		return 'Proposal queued. No savings or merge is claimed before native replay.';
	});
}
async function schedule() {
	scheduleKey ||= crypto.randomUUID();
	const key = scheduleKey;
	await work(async (s, signal) => {
		await createTopologySchedule(s, profileRef.value.trim(), Number(cadence.value), key, signal);
		return 'Recurring analysis configured; native worker must be running.';
	});
}
async function reject(p: TopologyUiProposal) {
	await work(async (s, signal) => {
		await rejectTopologyProposal(s, p.id, p.version, keyFor(p.id + ':reject:' + p.version), signal);
		return 'Proposal rejected locally. Any already-open Git PR remains for human review.';
	});
}
async function toggle(r: TopologyUiSchedule) {
	await work(async (s, signal) => {
		await updateTopologySchedule(
			s,
			r.id,
			r.version,
			!r.enabled,
			keyFor(r.id + ':schedule:' + r.version),
			signal,
		);
		return r.enabled ? 'Schedule paused.' : 'Schedule resumed.';
	});
}
const percentage = (bps: number | null) =>
	bps === null ? 'Not measurable' : (bps / 100).toFixed(2) + '%';
</script>
<template>
	<section class="topology-page" data-test-id="nrj8n-topology-advisor">
		<h1>Workflow topology advisor</h1>
		<p>
			Native R07 telemetry and matched F46 shadow replay determine measured savings. Approved
			candidate revisions may create a GitOps preview for a human to review. Nothing is
			automatically merged or deployed.
		</p>
		<form @submit.prevent="refresh">
			<label>Native project ID <input v-model="projectId" required /></label>
			<label>Native workflow ID <input v-model="workflowId" required /></label>
			<button :disabled="busy" type="submit">Load native proposals</button>
		</form>
		<form @submit.prevent="queue">
			<label>Trusted optimizer profile <input v-model="profileRef" required /></label>
			<button :disabled="busy || !projectId || !workflowId" type="submit">
				Queue optimization analysis
			</button>
		</form>
		<form @submit.prevent="schedule">
			<label
				>Recurring analysis interval (minutes)
				<input v-model.number="cadence" type="number" min="60" max="10080" required
			/></label>
			<button :disabled="busy || !projectId || !workflowId || !profileRef" type="submit">
				Configure schedule
			</button>
		</form>
		<p v-if="busy" role="status">Waiting for native evidence…</p>
		<p v-if="notice" role="status">{{ notice }}</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<section v-for="r in schedules" :key="r.id" class="evidence-card">
			<h2>Recurring analysis</h2>
			<p>
				{{ r.enabled ? 'Enabled' : 'Paused' }} · every {{ r.cadenceMinutes }} minutes · next
				{{ r.nextDueAt }}
			</p>
			<button :disabled="busy" type="button" @click="toggle(r)">
				{{ r.enabled ? 'Pause schedule' : 'Resume schedule' }}
			</button>
		</section>
		<section v-for="p in proposals" :key="p.id" class="evidence-card">
			<h2>Proposal {{ p.id.slice(0, 8) }}</h2>
			<p>Native state: {{ p.status }} (version {{ p.version }})</p>
			<p v-if="p.observedExecutions !== null">
				Observed 30-day workflow executions: {{ p.observedExecutions }}
			</p>
			<ul v-if="p.hotspots.length">
				<li v-for="h in p.hotspots" :key="h.nodeId">
					{{ h.nodeId }} · p95 {{ h.p95Ms }} ms · {{ h.failures }} observed failures
				</li>
			</ul>
			<h3 v-if="p.changes.length">Registered candidate changes</h3>
			<ul>
				<li v-for="(change, index) in p.changes" :key="index">{{ change }}</li>
			</ul>
			<div v-if="p.summary">
				<h3>
					{{
						p.summary.passes
							? 'Measured shadow acceptance passed'
							: 'Measured shadow acceptance failed'
					}}
				</h3>
				<p>
					{{ p.summary.sampleCount }} matched native cases. Cost reduction
					{{ percentage(p.summary.costReductionBps) }}; p95 latency {{ p.summary.baseP95 }} →
					{{ p.summary.candidateP95 }} ms ({{ percentage(p.summary.latencyReductionBps) }}).
				</p>
				<p>
					Projected monthly cost
					{{ formatProjectedUsd(p.summary.projectedBaselineMonthlyMicros) }} →
					{{ formatProjectedUsd(p.summary.projectedCandidateMonthlyMicros) }}; projected savings
					{{ formatProjectedUsd(p.summary.projectedMonthlySavingsMicros) }} at observed volume. Not
					realized savings.
				</p>
				<p>
					Output mismatches {{ p.summary.nonParity }}; external writes {{ p.summary.writes }};
					blocked writes {{ p.summary.blockedWrites }}; quality regressions
					{{ p.summary.qualityRegressions }}; invalid JSON {{ p.summary.invalidJson }}; baseline
					failures {{ p.summary.baselineFailures }}.
				</p>
			</div>
			<p v-else>No finalized native shadow measurements yet.</p>
			<a v-if="p.pullUrl" :href="p.pullUrl" target="_blank" rel="noopener noreferrer"
				>Review verified GitOps pull request</a
			>
			<button
				v-if="p.status !== 'rejected' && p.status !== 'shadow_rejected'"
				:disabled="busy"
				type="button"
				@click="reject(p)"
			>
				Reject proposal locally
			</button>
		</section>
	</section>
</template>
<style scoped>
.topology-page {
	padding: 24px;
	overflow: auto;
	height: 100%;
	display: flex;
	flex-direction: column;
	gap: 16px;
}
form {
	display: flex;
	flex-wrap: wrap;
	align-items: end;
	gap: 12px;
}
label {
	display: flex;
	flex-direction: column;
	gap: 4px;
}
input,
button {
	padding: 8px;
}
button {
	cursor: pointer;
}
button:disabled {
	cursor: not-allowed;
}
.evidence-card {
	border: 1px solid var(--color--foreground);
	border-radius: 8px;
	padding: 16px;
	display: flex;
	flex-direction: column;
	gap: 8px;
}
ul {
	padding-left: 24px;
}
</style>
