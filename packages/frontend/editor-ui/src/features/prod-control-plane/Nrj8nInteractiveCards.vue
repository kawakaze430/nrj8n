<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	cardInbox,
	cardReview,
	submitCard,
	canConfirmCard,
	type CardAction,
	type CardReview,
	type CardSummary,
} from './nrj8n-interactive-cards.api';
const projects = useProjectsStore(),
	available = computed(() => projects.availableProjects),
	project = ref(''),
	workflow = ref(''),
	items = ref<CardSummary[]>([]),
	cursor = ref<string | null>(null),
	selected = ref<CardReview | null>(null),
	pending = ref<CardAction | null>(null),
	note = ref(''),
	busy = ref(false),
	error = ref(''),
	result = ref(''),
	now = ref(Date.now());
let generation = 0,
	identity = '',
	requestKey = '',
	mounted = true,
	timer: ReturnType<typeof setInterval> | undefined;
const scope = () => ({ project: project.value, workflow: workflow.value });
function clear() {
	selected.value = null;
	pending.value = null;
	note.value = '';
	identity = '';
	requestKey = '';
}
watch(
	[project, workflow],
	() => {
		generation++;
		clear();
		items.value = [];
		cursor.value = null;
		busy.value = false;
		error.value = '';
		result.value = '';
	},
	{ flush: 'sync' },
);
async function work(fn: (g: number) => Promise<void>) {
	if (busy.value || !project.value || !workflow.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	try {
		await fn(g);
	} catch (e) {
		if (g === generation) error.value = e instanceof Error ? e.message : 'Card unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function refresh(append = false) {
	await work(async (g) => {
		const page = await cardInbox(scope(), append ? (cursor.value ?? undefined) : undefined);
		if (g !== generation) return;
		items.value = append
			? [
					...items.value,
					...page.items.filter((card) => !items.value.some((old) => old.cardId === card.cardId)),
				]
			: page.items;
		cursor.value = page.nextCursor;
		if (!append) clear();
	});
}
async function inspect(card: CardSummary) {
	await work(async (g) => {
		clear();
		result.value = '';
		const review = await cardReview(scope(), card);
		if (g === generation) selected.value = review;
	});
}
function choose(action: CardAction) {
	pending.value = action;
	note.value = '';
	identity = '';
	requestKey = '';
}
async function confirm() {
	const current = selected.value,
		action = pending.value;
	if (!current || !action || !canConfirmCard(current, action, note.value)) return;
	await work(async (g) => {
		const id = JSON.stringify([current.cardId, current.approvalVersion, action, note.value.trim()]);
		if (id !== identity) {
			identity = id;
			requestKey = crypto.randomUUID();
		}
		const active = scope();
		const receipt = await submitCard(active, current, action, note.value, requestKey);
		if (g !== generation) return;
		items.value = items.value.filter((card) => card.cardId !== current.cardId);
		clear();
		result.value =
			receipt.outcome === 'edit_requested'
				? 'Edit requested; original approval was not granted.'
				: receipt.outcome === 'pending'
					? 'Vote recorded; quorum is still pending.'
					: 'Canonical decision recorded: ' + receipt.outcome;
	});
}
onMounted(async () => {
	timer = setInterval(() => {
		now.value = Date.now();
		if (selected.value && now.value >= selected.value.expiresAtMs) clear();
	}, 1000);
	try {
		await projects.getAvailableProjects();
		if (mounted) project.value = available.value[0]?.id ?? '';
	} catch {
		if (mounted) error.value = 'Unable to load workspaces.';
	}
});
onBeforeUnmount(() => {
	mounted = false;
	generation++;
	if (timer !== undefined) clearInterval(timer);
	clear();
});
</script>
<template>
	<section :class="$style.page" data-test-id="nrj8n-interactive-cards">
		<header>
			<h1>Interactive approval cards</h1>
			<p>
				Review only assigned, current canonical approvals. A preview is read-only; requesting an
				edit does not approve the original action.
			</p>
		</header>
		<form :class="$style.controls" @submit.prevent="refresh()">
			<label
				>Workspace
				<select v-model="project" required>
					<option value="" disabled>Select workspace</option>
					<option v-for="p in available" :key="p.id" :value="p.id">{{ p.name }}</option>
				</select></label
			>
			<label
				>Workflow ID <input v-model="workflow" required autocomplete="off" maxlength="160"
			/></label>
			<button type="submit" :disabled="busy || !project || !workflow">Load assigned cards</button>
		</form>
		<p v-if="busy" role="status">Working…</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="result" role="status">{{ result }}</p>
		<p v-if="!items.length && !busy">No current assigned web cards in this page.</p>
		<ul :class="$style.stack">
			<li v-for="card in items" :key="card.cardId">
				<button type="button" :disabled="busy" @click="inspect(card)">
					{{ card.previewKind }} · {{ card.approvalId }}
				</button>
				Version {{ card.approvalVersion }}
			</li>
		</ul>
		<button v-if="cursor" type="button" :disabled="busy" @click="refresh(true)">Next page</button>
		<section v-if="selected" :class="$style.stack" aria-label="Assigned approval review">
			<h2>{{ selected.title }}</h2>
			<p>Expires {{ new Date(selected.expiresAtMs).toLocaleString() }}</p>
			<pre :class="$style.preview">{{ selected.preview }}</pre>
			<div :class="$style.controls">
				<button type="button" :disabled="busy" @click="choose('approve')">Approve</button
				><button type="button" :disabled="busy" @click="choose('edit')">Request edit</button
				><button type="button" :disabled="busy" @click="choose('reject')">Reject</button>
			</div>
			<form v-if="pending" :class="$style.stack" @submit.prevent="confirm">
				<p>
					Confirm permanent {{ pending === 'edit' ? 'edit request' : pending }} decision.
					{{ pending === 'edit' ? 'A new draft must be reviewed separately.' : '' }}
				</p>
				<label v-if="pending === 'edit'"
					>Changes requested <textarea v-model="note" minlength="4" maxlength="1000" required />
				</label>
				<div :class="$style.controls">
					<button type="submit" :disabled="busy || !canConfirmCard(selected, pending, note, now)">
						Confirm {{ pending }}</button
					><button
						type="button"
						:disabled="busy"
						@click="
							pending = null;
							note = '';
						"
					>
						Go back
					</button>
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
.preview {
	white-space: pre-wrap;
	overflow-wrap: anywhere;
}
</style>
