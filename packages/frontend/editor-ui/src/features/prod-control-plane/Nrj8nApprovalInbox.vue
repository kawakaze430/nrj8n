<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	inbox,
	detail,
	decide,
	progressUrl,
	parseApproval,
	type ApprovalSnapshot,
	type Vote,
} from './nrj8n-approval-inbox.api';
const projects = useProjectsStore(),
	available = computed(() => projects.availableProjects),
	project = ref(''),
	workflow = ref(''),
	items = ref<ApprovalSnapshot[]>([]),
	cursor = ref<string | null>(null),
	selected = ref<ApprovalSnapshot | null>(null),
	pendingVote = ref<Vote | null>(null),
	comment = ref(''),
	busy = ref(false),
	error = ref(''),
	streamStatus = ref('');
let generation = 0,
	source: EventSource | null = null,
	voteIdentity = '',
	voteKey = '';
const scope = () => ({ project: project.value, workflow: workflow.value });
const key = () =>
	Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
		b.toString(16).padStart(2, '0'),
	).join('');
function stop() {
	source?.close();
	source = null;
}
function clearVote() {
	pendingVote.value = null;
	comment.value = '';
	voteIdentity = '';
	voteKey = '';
}
watch(
	[project, workflow],
	() => {
		generation++;
		stop();
		items.value = [];
		cursor.value = null;
		selected.value = null;
		busy.value = false;
		error.value = '';
		streamStatus.value = '';
		clearVote();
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
	stop();
	clearVote();
});
async function operate(work: (g: number) => Promise<void>) {
	if (busy.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	try {
		await work(g);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Approval request unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function refresh() {
	await operate(async (g) => {
		const page = await inbox(scope());
		if (g === generation) {
			items.value = page.items;
			cursor.value = page.nextCursor;
		}
	});
}
async function next() {
	if (!cursor.value) return;
	await operate(async (g) => {
		const page = await inbox(scope(), cursor.value ?? undefined);
		if (g === generation) {
			items.value = [...items.value, ...page.items];
			cursor.value = page.nextCursor;
		}
	});
}
function apply(value: ApprovalSnapshot) {
	const current = selected.value;
	if (!current || value.id !== current.id || value.version < current.version) return;
	selected.value = value;
	items.value = items.value.map((item) => (item.id === value.id ? value : item));
	if (!value.canVote) clearVote();
	if (value.expired || value.status === 'approved' || value.status === 'rejected') {
		stop();
		streamStatus.value = 'Terminal snapshot';
	}
}
function subscribe(item: ApprovalSnapshot) {
	stop();
	const g = generation,
		s = scope();
	if (item.expired || item.status === 'approved' || item.status === 'rejected') {
		streamStatus.value = 'Terminal snapshot';
		return;
	}
	const stream = new EventSource(progressUrl(s, item.id), { withCredentials: true });
	source = stream;
	streamStatus.value = 'Connecting';
	stream.onopen = () => {
		if (g === generation && source === stream) streamStatus.value = 'Live';
	};
	stream.onerror = () => {
		if (g === generation && source === stream)
			streamStatus.value = 'Reconnecting; refresh if access changed.';
	};
	stream.addEventListener('progress', (event: Event) => {
		if (g !== generation || source !== stream) return;
		try {
			if (!(event instanceof MessageEvent) || typeof event.data !== 'string')
				throw Error('Invalid progress event.');
			apply(parseApproval(JSON.parse(event.data) as unknown, s.workflow, item.id));
		} catch {
			stop();
			streamStatus.value = 'Invalid progress; refresh required.';
		}
	});
}
async function inspect(item: ApprovalSnapshot) {
	await operate(async (g) => {
		const result = await detail(scope(), item.id);
		if (g === generation) {
			stop();
			clearVote();
			selected.value = result;
			subscribe(result);
		}
	});
}
async function submit() {
	const current = selected.value,
		decision = pendingVote.value;
	if (!current || !decision || !current.canVote) return;
	await operate(async (g) => {
		const identity = JSON.stringify([current.id, current.version, decision, comment.value]);
		if (voteIdentity !== identity) {
			voteIdentity = identity;
			voteKey = key();
		}
		const s = scope();
		await decide(s, current, decision, voteKey, comment.value);
		if (g === generation) {
			clearVote();
			const refreshed = await detail(s, current.id);
			if (g === generation) apply(refreshed);
		}
	});
}
</script>
<template>
	<section :class="$style.page" data-test-id="nrj8n-approval-inbox">
		<header>
			<h1>Human approval inbox</h1>
			<p>
				Review durable assigned gates. A vote is irrevocable; a workflow resumes only after its
				configured quorum.
			</p>
		</header>
		<form :class="$style.controls" @submit.prevent="refresh">
			<label
				>Workspace
				<select v-model="project" required>
					<option value="" disabled>Select workspace</option>
					<option v-for="p in available" :key="p.id" :value="p.id">{{ p.name }}</option>
				</select></label
			>
			<label
				>Workflow ID <input v-model="workflow" required maxlength="255" autocomplete="off"
			/></label>
			<button type="submit" :disabled="busy || !project">Load approvals</button>
		</form>
		<p v-if="busy" role="status">Working…</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="items.length === 0">No loaded approvals for this authorized workflow.</p>
		<ol :class="$style.list">
			<li v-for="item in items" :key="item.id">
				<button type="button" :disabled="busy" @click="inspect(item)">{{ item.title }}</button>
				{{
					item.expired && item.status !== 'approved' && item.status !== 'rejected'
						? 'Expired'
						: item.status
				}}
				· {{ item.approvals }} / {{ item.requiredQuorum }}
			</li>
		</ol>
		<button v-if="cursor" type="button" :disabled="busy" @click="next">Load next page</button>
		<section v-if="selected" :class="$style.detail" aria-label="Approval details">
			<h2>{{ selected.title }}</h2>
			<p>{{ selected.status }} · version {{ selected.version }} · {{ streamStatus }}</p>
			<progress
				:value="selected.approvals"
				:max="selected.requiredQuorum"
				aria-label="Approval quorum"
			/>
			<p>
				Expires {{ new Date(selected.expiresAt).toLocaleString() }}.
				{{
					selected.ownDecision ? 'Your vote: ' + selected.ownDecision : 'No recorded vote from you.'
				}}
			</p>
			<div v-if="selected.canVote" :class="$style.controls">
				<button type="button" :disabled="busy" @click="pendingVote = 'approve'">Approve</button
				><button type="button" :disabled="busy" @click="pendingVote = 'reject'">Reject</button
				><button type="button" :disabled="busy" @click="pendingVote = 'escalate'">Escalate</button>
			</div>
			<form
				v-if="selected.canVote && pendingVote"
				:class="$style.controls"
				@submit.prevent="submit"
			>
				<p>Confirm permanent {{ pendingVote }} vote.</p>
				<label>Private comment (optional) <textarea v-model="comment" maxlength="4096" /></label>
				<button type="submit" :disabled="busy">Confirm {{ pendingVote }}</button
				><button type="button" :disabled="busy" @click="clearVote">Cancel</button>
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
.controls label {
	display: grid;
	gap: var(--spacing--2xs);
}
.list,
.detail {
	display: grid;
	gap: var(--spacing--sm);
}
</style>
