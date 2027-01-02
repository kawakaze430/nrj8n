<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import { VIEWS } from '@/app/constants';
import {
	localTemplates,
	sanitizeImportTopology,
	type ImportPlatform,
} from './nrj8n-import-topology';
import { NativeImporterClient, type ImportPreviewDto } from './nrj8n-importer.api';
const client = new NativeImporterClient(),
	project = ref(''),
	name = ref(''),
	platform = ref<ImportPlatform>('n8n'),
	previewId = ref(''),
	error = ref(''),
	message = ref(''),
	busy = ref(false);
const doc = shallowRef<Record<string, unknown> | null>(null),
	preview = shallowRef<ImportPreviewDto | null>(null);
type Pending =
	| {
			kind: 'create';
			key: string;
			name: string;
			platform: ImportPlatform;
			document: Record<string, unknown>;
	  }
	| { kind: 'change'; key: string; id: string; version: number; action: 'instantiate' | 'archive' };
const pending = shallowRef<Pending | null>(null);
let generation = 0,
	controller: AbortController | undefined;
const step = computed(() => (preview.value?.status === 'instantiated' ? 3 : preview.value ? 2 : 1));
function reset() {
	generation++;
	controller?.abort();
	controller = undefined;
	busy.value = false;
	doc.value = null;
	preview.value = null;
	pending.value = null;
	previewId.value = '';
	error.value = '';
	message.value = '';
}
watch(project, reset, { flush: 'sync' });
onBeforeUnmount(reset);
watch(
	platform,
	() => {
		doc.value = null;
	},
	{ flush: 'sync' },
);
async function run(work: (g: number, signal: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	busy.value = true;
	error.value = '';
	message.value = '';
	const g = generation;
	controller = new AbortController();
	try {
		await work(g, controller.signal);
	} catch (e) {
		if (g === generation) error.value = e instanceof Error ? e.message : 'Import failed.';
	} finally {
		if (g === generation) {
			busy.value = false;
			controller = undefined;
		}
	}
}
function alive(g: number) {
	if (g !== generation) throw new Error('Import context changed.');
}
async function choose(event: Event) {
	const input = event.target as HTMLInputElement,
		file = input.files?.[0];
	input.value = '';
	if (!file) return;
	await run(async (g) => {
		if (file.size > 1048576) throw new Error('Choose a JSON file of at most 1 MiB.');
		let source: unknown;
		try {
			source = JSON.parse(await file.text());
		} catch {
			throw new Error('Invalid JSON file.');
		}
		const safe = sanitizeImportTopology(platform.value, source);
		alive(g);
		doc.value = safe;
		message.value = 'Topology prepared locally. Credentials, source names and parameters removed.';
	});
}
function template(id: string) {
	const t = localTemplates.find((t) => t.id === id);
	if (!t) return;
	platform.value = 'custom';
	name.value = t.name;
	doc.value = sanitizeImportTopology('custom', t.document);
	preview.value = null;
	message.value = 'Template selected. Create a preview before importing.';
}
async function transmit(g: number, signal: AbortSignal) {
	const p = pending.value;
	if (!p) throw new Error('No pending request.');
	const result =
		p.kind === 'create'
			? await client.create(project.value, p.name, p.platform, p.document, p.key, signal)
			: await client.change(project.value, p.id, p.version, p.action, p.key, signal);
	alive(g);
	preview.value = result;
	previewId.value = result.id;
	pending.value = null;
	doc.value = null;
	message.value =
		result.status === 'instantiated'
			? 'Inactive workflow created. Configure and enable nodes manually.'
			: result.status === 'archived'
				? 'Preview archived.'
				: 'Review the mapped topology before importing.';
}
async function create() {
	await run(async (g, signal) => {
		if (!doc.value || pending.value) throw new Error('Choose a source file or template first.');
		pending.value = {
			kind: 'create',
			key: crypto.randomUUID(),
			name: name.value.trim(),
			platform: platform.value,
			document: doc.value,
		};
		await transmit(g, signal);
	});
}
async function change(action: 'instantiate' | 'archive') {
	await run(async (g, signal) => {
		if (!preview.value || pending.value) throw new Error('Load a preview first.');
		const row = preview.value;
		pending.value = {
			kind: 'change',
			key: crypto.randomUUID(),
			id: row.id,
			version: row.version,
			action,
		};
		await transmit(g, signal);
	});
}
async function load() {
	await run(async (g, signal) => {
		if (pending.value) throw new Error('Resolve the pending request first.');
		const row = await client.read(project.value, previewId.value, signal);
		alive(g);
		preview.value = row;
	});
}
async function retry() {
	await run(transmit);
}
function discard() {
	pending.value = null;
	doc.value = null;
	preview.value = null;
	message.value = 'Pending local request discarded. Reload the preview ID before retrying.';
}
</script>
<template>
	<section class="importer" data-test-id="nrj8n-native-importer">
		<h1>Workflow importer &amp; templates</h1>
		<p>
			Step {{ step }} of 3:
			{{
				step === 1
					? 'Choose a source'
					: step === 2
						? 'Review safe topology'
						: 'Configure your inactive workflow'
			}}
		</p>
		<label>Project ID <input v-model="project" :disabled="busy" autocomplete="off" /></label>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<div v-if="step === 1" class="panel">
			<h2>Interactive templates</h2>
			<div class="templates">
				<button
					v-for="t in localTemplates"
					:key="t.id"
					:disabled="busy || !!pending"
					@click="template(t.id)"
				>
					<strong>{{ t.name }}</strong
					><br />{{ t.description }}
				</button>
			</div>
			<h2>Import an existing export</h2>
			<label
				>Source platform
				<select v-model="platform" :disabled="busy || !!pending">
					<option>n8n</option>
					<option>make</option>
					<option>zapier</option>
					<option>custom</option>
				</select></label
			>
			<label
				>JSON export
				<input
					type="file"
					accept=".json,application/json"
					:disabled="busy || !!pending"
					@change="choose"
			/></label>
			<label
				>New workflow name
				<input v-model="name" maxlength="128" :disabled="busy || !!pending" autocomplete="off"
			/></label>
			<button :disabled="busy || !doc || name.trim().length < 2 || !!pending" @click="create">
				Create safe preview
			</button>
		</div>
		<div class="row">
			<label
				>Existing preview ID
				<input v-model="previewId" :disabled="busy || !!pending" autocomplete="off" /></label
			><button :disabled="busy || !!pending" @click="load">Reload preview</button>
		</div>
		<div v-if="preview" class="panel">
			<h2>{{ preview.name }}</h2>
			<p>
				{{ preview.preview.nodes.length }} nodes · {{ preview.preview.edges.length }} connections ·
				{{ preview.preview.unmappedCount }} unsupported
			</p>
			<ol>
				<li v-for="n in preview.preview.nodes" :key="n.id">
					{{ n.id }}: {{ n.sourceLabel }}
					<strong v-if="!n.targetType">Unsupported — import blocked</strong
					><span v-else-if="n.needsConfiguration"> (configure and enable manually)</span>
				</li>
			</ol>
			<ul>
				<li v-for="(e, i) in preview.preview.edges" :key="i">
					{{ e.from }} [{{ e.outputIndex }}] → {{ e.to }} [{{ e.inputIndex }}]
				</li>
			</ul>
			<button
				v-if="preview.status === 'preview'"
				:disabled="busy || !!pending || preview.preview.unmappedCount > 0"
				@click="change('instantiate')"
			>
				Create inactive workflow
			</button>
			<button
				v-if="preview.status !== 'archived'"
				:disabled="busy || !!pending"
				@click="change('archive')"
			>
				Archive preview (does not delete workflow)
			</button>
			<RouterLink
				v-if="preview.workflowId"
				:to="{ name: VIEWS.WORKFLOW, params: { workflowId: preview.workflowId } }"
				>Open native workflow editor</RouterLink
			>
		</div>
		<div class="row">
			<button v-if="pending" :disabled="busy" @click="retry">Retry exact request</button
			><button :disabled="busy" @click="discard">
				Start another import / discard local request
			</button>
		</div>
	</section>
</template>
<style scoped>
.importer {
	max-width: 880px;
	margin: 24px auto;
	padding: 24px;
	display: grid;
	gap: 14px;
}
.panel,
label {
	display: grid;
	gap: 8px;
}
.templates,
.row {
	display: flex;
	flex-wrap: wrap;
	gap: 8px;
}
.templates button {
	flex: 1;
	min-width: 180px;
	text-align: left;
}
button,
input,
select {
	border: 1px solid var(--color-foreground-base);
	border-radius: 4px;
	padding: 8px;
}
</style>
