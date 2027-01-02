<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	canDecide,
	handoffDecision,
	handoffDetail,
	handoffPage,
	type HandoffSnapshot,
	type HandoffVote,
} from './nrj8n-agent-handoffs.api';

const projects = useProjectsStore();
const available = computed(() => projects.availableProjects);
const project = ref('');
const items = ref<HandoffSnapshot[]>([]);
const cursor = ref<string | null>(null);
const selected = ref<HandoffSnapshot | null>(null);
const pending = ref<HandoffVote | null>(null);
const note = ref('');
const busy = ref(false);
const error = ref('');
const pollError = ref('');
const now = ref(Date.now());
let generation = 0;
let mounted = true;
let interval: ReturnType<typeof setInterval> | undefined;
let polling = false;
let voteKey = '';
let voteIdentity = '';

function clearVote() {
	pending.value = null;
	note.value = '';
	voteKey = '';
	voteIdentity = '';
}
watch(
	project,
	() => {
		generation++;
		items.value = [];
		cursor.value = null;
		selected.value = null;
		error.value = '';
		pollError.value = '';
		busy.value = false;
		clearVote();
	},
	{ flush: 'sync' },
);

async function operate(work: (g: number) => Promise<void>) {
	if (busy.value || !project.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	try {
		await work(g);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Verified handoff unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function refresh(append = false) {
	await operate(async (g) => {
		const page = await handoffPage(project.value, append ? (cursor.value ?? undefined) : undefined);
		if (g !== generation) return;
		items.value = append
			? [
					...items.value,
					...page.entries.filter(
						(row) => !items.value.some((old) => old.handoffId === row.handoffId),
					),
				]
			: page.entries;
		cursor.value = page.nextCursor;
	});
}
function update(row: HandoffSnapshot) {
	if (selected.value?.handoffId !== row.handoffId || row.version < selected.value.version) return;
	if (row.version !== selected.value.version || (pending.value && !canDecide(row, pending.value)))
		clearVote();
	selected.value = row;
	items.value = items.value.map((old) => (old.handoffId === row.handoffId ? row : old));
}
async function inspect(row: HandoffSnapshot) {
	await operate(async (g) => {
		const detail = await handoffDetail(project.value, row.handoffId);
		if (g === generation) {
			clearVote();
			selected.value = detail;
			pollError.value = '';
		}
	});
}
async function poll() {
	now.value = Date.now();
	const current = selected.value;
	if (!current || busy.value || polling || current.receiptStatus !== null) return;
	const g = generation,
		activeProject = project.value;
	polling = true;
	try {
		const row = await handoffDetail(activeProject, current.handoffId);
		if (g === generation && selected.value?.handoffId === current.handoffId) {
			update(row);
			pollError.value = '';
		}
	} catch {
		if (g === generation && selected.value?.handoffId === current.handoffId) {
			pollError.value =
				'Unable to verify the current state. Refresh to restore the decision controls.';
			clearVote();
		}
	} finally {
		polling = false;
	}
}
function begin(vote: HandoffVote) {
	if (selected.value && !pollError.value && canDecide(selected.value, vote, now.value)) {
		clearVote();
		pending.value = vote;
	}
}
async function submit() {
	const current = selected.value,
		vote = pending.value;
	if (!current || !vote || pollError.value || !canDecide(current, vote, Date.now())) return;
	await operate(async (g) => {
		const identity = JSON.stringify([
			project.value,
			current.handoffId,
			current.version,
			vote,
			note.value,
		]);
		if (voteIdentity !== identity) {
			voteIdentity = identity;
			voteKey = crypto.randomUUID();
		}
		const activeProject = project.value;
		await handoffDecision(activeProject, current, vote, voteKey, note.value);
		if (g !== generation) return;
		clearVote();
		try {
			const row = await handoffDetail(activeProject, current.handoffId);
			if (g === generation) update(row);
		} catch {
			if (g === generation)
				pollError.value = 'Decision submitted; refresh to verify the committed state.';
		}
	});
}
onMounted(async () => {
	const g = generation;
	try {
		await projects.getAvailableProjects();
		if (g === generation) project.value = available.value[0]?.id ?? '';
	} catch {
		if (g === generation) error.value = 'Unable to load native workspaces.';
	}
	if (mounted && (g === generation || g + 1 === generation)) await refresh();
});
onMounted(() => {
	interval = setInterval(() => {
		void poll();
	}, 5000);
});
onBeforeUnmount(() => {
	mounted = false;
	generation++;
	if (interval !== undefined) clearInterval(interval);
	clearVote();
});
</script>

<template>
	<section :class="$style.page" data-test-id="nrj8n-agent-handoff-inbox">
		<header>
			<h1>Verified agent checkpoint handoffs</h1>
			<p>
				Only signed R38/R40 stopped checkpoints are listed. Reviewers vote on the saved checkpoint;
				a worker restores or cancels it only after the required decision.
			</p>
		</header>
		<form :class="$style.controls" @submit.prevent="refresh()">
			<label
				>Workspace
				<select v-model="project" required>
					<option value="" disabled>Select workspace</option>
					<option v-for="p in available" :key="p.id" :value="p.id">{{ p.name }}</option>
				</select>
			</label>
			<button type="submit" :disabled="busy || !project">Load handoffs</button>
		</form>
		<p v-if="busy" role="status">Working…</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="!items.length && !busy">No authorized handoffs in this page.</p>
		<ol :class="$style.stack">
			<li v-for="row in items" :key="row.handoffId">
				<button type="button" :disabled="busy" @click="inspect(row)">
					{{ row.agentSessionId }}
				</button>
				{{ row.status }} · {{ row.approvals }} / {{ row.requiredApprovals }}
			</li>
		</ol>
		<button v-if="cursor" type="button" :disabled="busy" @click="refresh(true)">Next page</button>
		<section v-if="selected" :class="$style.stack" aria-label="Verified handoff details">
			<h2>{{ selected.agentSessionId }} · {{ selected.sourceSystem }}</h2>
			<p>{{ selected.status }} · Version {{ selected.version }}</p>
			<p>Signed VM stop: {{ new Date(selected.vmStoppedAtMs).toLocaleString() }}</p>
			<p>Decision expires: {{ new Date(selected.callbackExpiresAtMs).toLocaleString() }}</p>
			<progress
				:value="selected.approvals"
				:max="selected.requiredApprovals"
				aria-label="Approval quorum"
			/>
			<p>
				{{ selected.approvals }} / {{ selected.requiredApprovals }} approvals.
				{{ selected.ownApproval ? 'Your approval is recorded.' : 'No approval recorded from you.' }}
			</p>
			<p v-if="selected.receiptStatus !== null">
				Verified provider receipt: {{ selected.receiptStatus }}. Measured idle VM minutes:
				{{ selected.idleVmMinutesBurned }}. Zero-idle target
				{{ selected.zeroIdleTargetMet ? 'met' : 'not met' }}.
			</p>
			<p v-else>No verified provider receipt yet; idle usage is unknown.</p>
			<p v-if="pollError" role="alert">{{ pollError }}</p>
			<button type="button" :disabled="busy" @click="inspect(selected)">Refresh details</button>
			<div :class="$style.controls">
				<button
					v-if="canDecide(selected, 'approve_and_resume', now)"
					type="button"
					:disabled="busy || !!pollError"
					@click="begin('approve_and_resume')"
				>
					Approve resume
				</button>
				<button
					v-if="canDecide(selected, 'cancel_checkpoint', now)"
					type="button"
					:disabled="busy || !!pollError"
					@click="begin('cancel_checkpoint')"
				>
					Cancel checkpoint
				</button>
			</div>
			<form
				v-if="pending && canDecide(selected, pending, now) && !pollError"
				:class="$style.stack"
				@submit.prevent="submit"
			>
				<p>
					{{
						pending === 'approve_and_resume'
							? 'Confirm your permanent approval vote. Resume is queued only after quorum.'
							: 'Confirm cancellation. This permanently prevents this checkpoint from resuming.'
					}}
				</p>
				<label
					>Reviewer note (optional)<textarea v-model="note" maxlength="500" :disabled="busy" />
				</label>
				<div :class="$style.controls">
					<button type="submit" :disabled="busy">
						Confirm {{ pending === 'approve_and_resume' ? 'approval' : 'cancellation' }}
					</button>
					<button type="button" :disabled="busy" @click="clearVote">Go back</button>
				</div>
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
