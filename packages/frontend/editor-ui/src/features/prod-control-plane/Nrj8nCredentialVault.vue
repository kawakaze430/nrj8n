<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	changeVault,
	createVault,
	listVault,
	parseVaultRecord,
	readVault,
	vaultProgress,
	type VaultRecord,
} from './nrj8n-credential-vault.api';

const projects = useProjectsStore();
const available = computed(() => projects.availableProjects);
const project = ref('');
const items = ref<VaultRecord[]>([]);
const selected = ref<VaultRecord | null>(null);
const name = ref('');
const provider = ref('');
const secret = ref('');
const expiresIn = ref(3600);
const scopes = ref('');
const replacement = ref('');
const action = ref<'rotate' | 'revoke' | null>(null);
const busy = ref(false);
const error = ref('');
const progress = ref('');
const stale = ref(false);
const canNext = ref(false);
let offset = 0;
let generation = 0;
let mounted = true;
let stream: EventSource | null = null;
const createKey = ref('');
let updateKey = '';

function closeStream() {
	stream?.close();
	stream = null;
}
function resetSelection() {
	closeStream();
	selected.value = null;
	action.value = null;
	replacement.value = '';
	updateKey = '';
	progress.value = '';
	stale.value = false;
}
watch(
	project,
	() => {
		generation++;
		items.value = [];
		offset = 0;
		canNext.value = false;
		secret.value = '';
		createKey.value = '';
		resetSelection();
		error.value = '';
		busy.value = false;
	},
	{ flush: 'sync' },
);
async function work(task: (g: number) => Promise<void>) {
	if (!project.value || busy.value) return;
	const g = generation;
	busy.value = true;
	error.value = '';
	try {
		await task(g);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Credential vault unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function load(append = false) {
	await work(async (g) => {
		const start = append ? offset : 0;
		const result = await listVault(project.value, start);
		if (g !== generation) return;
		items.value = append
			? [...items.value, ...result.filter((row) => !items.value.some((old) => old.id === row.id))]
			: result;
		offset = start + result.length;
		canNext.value = result.length === 50;
	});
}
function apply(row: VaultRecord) {
	if (selected.value?.id === row.id && row.version >= selected.value.version) {
		if (row.version !== selected.value.version) {
			action.value = null;
			replacement.value = '';
			updateKey = '';
		}
		selected.value = row;
	}
	items.value = items.value.map((old) =>
		old.id === row.id && row.version >= old.version ? row : old,
	);
}
function subscribe(row: VaultRecord) {
	closeStream();
	stale.value = false;
	if (row.status === 'revoked') {
		progress.value = 'Revoked';
		return;
	}
	const g = generation;
	const source = new EventSource(vaultProgress(project.value, row.id), { withCredentials: true });
	stream = source;
	progress.value = 'Connecting';
	source.onopen = () => {
		if (g === generation && stream === source)
			progress.value = 'Connected; awaiting verified state';
	};
	source.onerror = () => {
		if (g !== generation || stream !== source) return;
		stale.value = true;
		action.value = null;
		replacement.value = '';
		progress.value = 'Connection interrupted; refresh before changing credential.';
	};
	source.addEventListener('progress', (event) => {
		if (g !== generation || stream !== source) return;
		try {
			if (!(event instanceof MessageEvent) || typeof event.data !== 'string')
				throw new Error('Invalid progress.');
			const current = parseVaultRecord(JSON.parse(event.data) as unknown, row.id);
			apply(current);
			stale.value = false;
			progress.value = current.status === 'revoked' ? 'Revoked' : 'Live';
			if (current.status === 'revoked') closeStream();
		} catch {
			closeStream();
			stale.value = true;
			action.value = null;
			replacement.value = '';
			progress.value = 'Invalid progress; refresh required.';
		}
	});
}
async function select(row: VaultRecord) {
	await work(async (g) => {
		resetSelection();
		const result = await readVault(project.value, row.id);
		if (g !== generation) return;
		selected.value = result;
		apply(result);
		subscribe(result);
	});
}
async function create() {
	if (busy.value) return;
	const input = {
		credentialName: name.value,
		provider: provider.value,
		secretValue: secret.value,
		expiresInSeconds: expiresIn.value,
		oauthScopes: scopes.value.split(/\s+/).filter(Boolean),
	};
	await work(async (g) => {
		if (!createKey.value) createKey.value = crypto.randomUUID();
		secret.value = '';
		const scope = project.value;
		const created = await createVault(scope, input, createKey.value);
		const row = await readVault(scope, created.id);
		if (g !== generation) return;
		createKey.value = '';
		name.value = '';
		scopes.value = '';
		items.value = [row, ...items.value.filter((old) => old.id !== row.id)];
		resetSelection();
		selected.value = row;
		subscribe(row);
	});
}
function begin(next: 'rotate' | 'revoke') {
	if (stale.value || selected.value?.status !== 'active') return;
	if (action.value !== next) updateKey = '';
	replacement.value = '';
	action.value = next;
}
async function update() {
	const row = selected.value;
	const next = action.value;
	if (!row || !next || stale.value || row.status !== 'active') return;
	const body =
		next === 'rotate'
			? {
					action: 'rotate' as const,
					version: row.version,
					newSecretValue: replacement.value,
					expiresInSeconds: expiresIn.value,
				}
			: { action: 'revoke' as const, version: row.version };
	await work(async (g) => {
		if (!updateKey) updateKey = crypto.randomUUID();
		replacement.value = '';
		const scope = project.value;
		try {
			await changeVault(scope, row.id, body, updateKey);
			const refreshed = await readVault(scope, row.id);
			if (g !== generation) return;
			updateKey = '';
			action.value = null;
			apply(refreshed);
			subscribe(refreshed);
		} catch (e) {
			if (g === generation) stale.value = true;
			throw e;
		}
	});
}
onMounted(async () => {
	try {
		await projects.getAvailableProjects();
		if (!mounted) return;
		project.value = available.value[0]?.id ?? '';
		await load();
	} catch {
		if (mounted) error.value = 'Unable to load workspaces.';
	}
});
onBeforeUnmount(() => {
	mounted = false;
	generation++;
	secret.value = '';
	replacement.value = '';
	closeStream();
});
</script>

<template>
	<section :class="$style.page" data-test-id="nrj8n-credential-vault">
		<header>
			<h1>Project credential vault</h1>
			<p>
				Service-owned secrets are encrypted with a configured project key. Existing n8n OAuth
				connections stay in the native Credentials manager. This page never displays stored secret
				values.
			</p>
		</header>
		<form :class="$style.controls" @submit.prevent="load()">
			<label
				>Workspace
				<select v-model="project" required>
					<option value="" disabled>Select workspace</option>
					<option v-for="item in available" :key="item.id" :value="item.id">{{ item.name }}</option>
				</select></label
			>
			<button type="submit" :disabled="busy || !project">Load credentials</button>
		</form>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="busy" role="status">Working…</p>
		<form v-if="project" :class="$style.stack" @submit.prevent="create">
			<h2>Store service secret</h2>
			<label>Name <input v-model="name" required maxlength="200" /></label>
			<label
				>Configured provider <input v-model="provider" required maxlength="120" autocomplete="off"
			/></label>
			<label
				>Secret
				<input
					v-model="secret"
					type="password"
					required
					maxlength="8192"
					autocomplete="new-password"
			/></label>
			<label>Scopes (space separated) <input v-model="scopes" maxlength="4096" /></label>
			<label
				>Expires in seconds
				<input v-model.number="expiresIn" type="number" min="60" max="31536000" required
			/></label>
			<p v-if="createKey">
				Previous response unconfirmed. Re-enter the same secret and retry with the existing request
				key.
			</p>
			<button type="submit" :disabled="busy">Store encrypted secret</button>
		</form>
		<p v-if="!items.length && !busy">
			No credentials in this page. A workspace must have a vault configured by the operator.
		</p>
		<ul :class="$style.stack">
			<li v-for="row in items" :key="row.id">
				<button type="button" :disabled="busy" @click="select(row)">
					{{ row.credentialName }}
				</button>
				{{ row.provider }} · {{ row.status }} · version {{ row.version }}
			</li>
		</ul>
		<button v-if="canNext" type="button" :disabled="busy" @click="load(true)">Next page</button>
		<section v-if="selected" :class="$style.stack">
			<h2>{{ selected.credentialName }}</h2>
			<p>{{ selected.status }} · version {{ selected.version }} · {{ progress }}</p>
			<p>
				Expires {{ selected.expiresAt }}. Scopes: {{ selected.oauthScopes.join(', ') || 'None' }}
			</p>
			<div :class="$style.controls">
				<button type="button" :disabled="busy" @click="select(selected)">Refresh details</button>
				<button
					type="button"
					:disabled="busy || stale || selected.status !== 'active'"
					@click="begin('rotate')"
				>
					Rotate secret
				</button>
				<button
					type="button"
					:disabled="busy || stale || selected.status !== 'active'"
					@click="begin('revoke')"
				>
					Revoke
				</button>
			</div>
			<form v-if="action" :class="$style.stack" @submit.prevent="update">
				<label v-if="action === 'rotate'"
					>Replacement
					<input
						v-model="replacement"
						type="password"
						maxlength="8192"
						required
						autocomplete="new-password"
				/></label>
				<p v-else>
					Revoking permanently removes this vault's current encrypted secret. Previously issued
					copies or historical backups cannot be recalled.
				</p>
				<button type="submit" :disabled="busy || stale">Confirm {{ action }}</button>
				<button
					type="button"
					@click="
						action = null;
						replacement = '';
					"
				>
					Cancel
				</button>
			</form>
		</section>
	</section>
</template>
<style module lang="scss">
.page {
	display: grid;
	gap: var(--spacing--lg);
	max-width: 60rem;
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
