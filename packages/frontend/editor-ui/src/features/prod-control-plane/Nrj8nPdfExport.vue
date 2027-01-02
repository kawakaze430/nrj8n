<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	createPdfExport,
	downloadPdfExport,
	listPdfExports,
	parsePdfProgress,
	pdfProgress,
	readPdfExport,
	type PdfExportInput,
	type PdfExportRecord,
} from './nrj8n-pdf-export.api';

const projects = useProjectsStore();
const available = computed(() => projects.availableProjects);
const project = ref('');
const records = ref<PdfExportRecord[]>([]);
const selected = ref<PdfExportRecord | null>(null);
const busy = ref(false),
	error = ref(''),
	progress = ref(''),
	preview = ref('');
const form = reactive<PdfExportInput>({
	reportTitle: '',
	templateId: 'report.v1',
	brandColorHex: '#1A73E8',
	pdfProfile: 'PDF/A-2b',
	renderer: 'chromium',
	htmlBody: '<h1>Report</h1><p>Enter report content</p>',
	slaBudgetMs: 900,
});
let generation = 0,
	mounted = true,
	operationKey = '',
	stream: EventSource | null = null;
function closePreview() {
	if (preview.value) URL.revokeObjectURL(preview.value);
	preview.value = '';
}
function closeStream() {
	stream?.close();
	stream = null;
}
function resetSelection() {
	closeStream();
	closePreview();
	selected.value = null;
	progress.value = '';
}
watch(
	project,
	() => {
		generation++;
		records.value = [];
		resetSelection();
		error.value = '';
		busy.value = false;
		operationKey = '';
		form.reportTitle = '';
		form.htmlBody = '<h1>Report</h1><p>Enter report content</p>';
	},
	{ flush: 'sync' },
);
watch(
	form,
	() => {
		operationKey = '';
	},
	{ deep: true, flush: 'sync' },
);
async function work(task: (g: number, scope: string) => Promise<void>) {
	if (busy.value || !project.value) return;
	const g = generation,
		scope = project.value;
	busy.value = true;
	error.value = '';
	try {
		await task(g, scope);
	} catch (e) {
		if (g === generation) error.value = e instanceof Error ? e.message : 'PDF export unavailable.';
	} finally {
		if (g === generation) busy.value = false;
	}
}
async function load() {
	await work(async (g, scope) => {
		const rows = await listPdfExports(scope);
		if (g === generation) records.value = rows;
	});
}
function apply(row: PdfExportRecord) {
	records.value = [row, ...records.value.filter((old) => old.id !== row.id)];
	if (selected.value?.id === row.id && row.version >= selected.value.version) {
		if (row.version !== selected.value.version) closePreview();
		selected.value = row;
	}
}
function subscribe(row: PdfExportRecord) {
	closeStream();
	if (row.status !== 'queued') {
		progress.value = 'Verified ' + row.status;
		return;
	}
	const g = generation,
		scope = project.value,
		source = new EventSource(pdfProgress(scope, row.id), { withCredentials: true });
	stream = source;
	progress.value = 'Connecting';
	let errors = 0;
	source.onopen = () => {
		if (g === generation && stream === source) {
			errors = 0;
			progress.value = 'Waiting for verified PDF';
		}
	};
	source.onerror = () => {
		if (g === generation && stream === source) {
			errors++;
			progress.value = 'Progress reconnecting; HTML fallback remains available.';
			if (errors >= 3) {
				closeStream();
				progress.value = 'Progress unavailable. Refresh to check render.';
			}
		}
	};
	source.addEventListener('progress', (event) => {
		if (g !== generation || stream !== source) return;
		try {
			if (!(event instanceof MessageEvent) || typeof event.data !== 'string')
				throw new Error('Invalid progress.');
			const message = parsePdfProgress(JSON.parse(event.data) as unknown, row.id);
			if (message.version > (selected.value?.version ?? 0)) {
				void readPdfExport(scope, row.id)
					.then((current) => {
						if (g !== generation || stream !== source) return;
						apply(current);
						progress.value = 'Verified ' + current.status;
						if (current.status !== 'queued') closeStream();
					})
					.catch(() => {
						if (g === generation && stream === source) {
							closeStream();
							progress.value = 'Refresh to verify export.';
						}
					});
			}
		} catch {
			closeStream();
			progress.value = 'Invalid progress. Refresh to verify state.';
		}
	});
}
async function select(row: PdfExportRecord) {
	await work(async (g, scope) => {
		resetSelection();
		const fresh = await readPdfExport(scope, row.id);
		if (g !== generation) return;
		selected.value = fresh;
		apply(fresh);
		subscribe(fresh);
	});
}
async function submit() {
	const body = { ...form };
	await work(async (g, scope) => {
		if (!operationKey) operationKey = crypto.randomUUID();
		const created = await createPdfExport(scope, body, operationKey),
			row = await readPdfExport(scope, created.jobId);
		if (g !== generation) return;
		operationKey = '';
		resetSelection();
		selected.value = row;
		apply(row);
		subscribe(row);
	});
}
async function artifact(mode: 'download' | 'preview') {
	const row = selected.value;
	if (!row || (mode === 'preview' && row.artifactMimeType !== 'text/html')) return;
	await work(async (g, scope) => {
		const result = await downloadPdfExport(scope, row);
		if (g !== generation || selected.value?.id !== row.id || selected.value.version !== row.version)
			return;
		const url = URL.createObjectURL(result.blob);
		if (mode === 'preview') {
			closePreview();
			preview.value = url;
		} else {
			const link = document.createElement('a');
			link.href = url;
			link.download = result.filename;
			document.body.appendChild(link);
			link.click();
			link.remove();
			setTimeout(() => URL.revokeObjectURL(url), 1000);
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
	resetSelection();
});
</script>

<template>
	<section :class="$style.page" data-test-id="nrj8n-pdf-export">
		<h1>Branded PDF reports</h1>
		<p>
			Create a tenant-scoped export. HTML is available while the verified R01 renderer completes. A
			PDF is downloadable only after independent validation.
		</p>
		<form :class="$style.controls" @submit.prevent="load">
			<label
				>Workspace
				<select v-model="project" required data-test-id="pdf-project">
					<option value="" disabled>Select workspace</option>
					<option v-for="item in available" :key="item.id" :value="item.id">{{ item.name }}</option>
				</select>
			</label>
			<button type="submit" :disabled="busy || !project">Refresh exports</button>
		</form>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="busy" role="status">Working…</p>
		<form v-if="project" :class="$style.stack" @submit.prevent="submit">
			<h2>New report</h2>
			<label
				>Title
				<input
					v-model="form.reportTitle"
					required
					minlength="2"
					maxlength="160"
					data-test-id="pdf-title"
			/></label>
			<label>Template ID <input v-model="form.templateId" required maxlength="128" /></label>
			<label>Brand colour <input v-model="form.brandColorHex" type="color" /></label>
			<label
				>Format
				<select v-model="form.pdfProfile">
					<option>PDF/A-2b</option>
					<option>PDF/A-3b</option>
					<option>PDF-1.7</option>
				</select>
			</label>
			<label
				>Renderer
				<select v-model="form.renderer">
					<option value="chromium">Chromium</option>
					<option value="libreoffice">LibreOffice</option>
				</select></label
			>
			<label
				>Report markup (attribute-free tags)
				<textarea
					v-model="form.htmlBody"
					required
					maxlength="200000"
					rows="7"
					data-test-id="pdf-markup"
				/>
			</label>
			<button type="submit" :disabled="busy">Queue report</button>
		</form>
		<h2>Exports</h2>
		<p v-if="records.length === 0 && !busy">No exports in this workspace.</p>
		<ul :class="$style.stack">
			<li v-for="row in records" :key="row.id">
				<button type="button" :disabled="busy" @click="select(row)">
					{{ row.reportTitle }} · {{ row.status }} · v{{ row.version }}
				</button>
			</li>
		</ul>
		<article v-if="selected" :class="$style.stack" data-test-id="pdf-detail">
			<h2>{{ selected.reportTitle }}</h2>
			<p role="status">{{ progress }}</p>
			<p>
				{{ selected.pdfProfile }} · {{ selected.byteLength }} bytes ·
				{{ selected.artifactMimeType === 'application/pdf' ? 'Verified PDF' : 'HTML fallback' }}
			</p>
			<p v-if="selected.renderLatencyMs !== null">
				Observed render: {{ selected.renderLatencyMs }} ms
			</p>
			<p>
				SHA-256: <code>{{ selected.artifactChecksumSha256 }}</code>
			</p>
			<button type="button" :disabled="busy" @click="select(selected)">Verify latest state</button>
			<button
				v-if="selected.status === 'queued' || selected.status === 'rendered'"
				type="button"
				:disabled="busy"
				@click="artifact('download')"
			>
				{{
					selected.artifactMimeType === 'application/pdf'
						? 'Download verified PDF'
						: 'Download HTML fallback'
				}}
			</button>
			<button
				v-if="selected.status === 'queued'"
				type="button"
				:disabled="busy"
				@click="artifact('preview')"
			>
				Preview HTML fallback
			</button>
			<iframe
				v-if="preview"
				:src="preview"
				sandbox=""
				referrerpolicy="no-referrer"
				title="Sandboxed report preview"
				:class="$style.preview"
			/>
		</article>
	</section>
</template>

<style module lang="scss">
.page {
	display: grid;
	gap: var(--spacing--md);
	padding: var(--spacing--lg);
	max-width: 1100px;
	margin: auto;
}
.controls {
	display: flex;
	gap: var(--spacing--sm);
	align-items: end;
	flex-wrap: wrap;
}
.stack {
	display: grid;
	gap: var(--spacing--sm);
	max-width: 860px;
}
.stack label,
.controls label {
	display: grid;
	gap: var(--spacing--2xs);
}
.page input,
.page select,
.page textarea,
.page button {
	padding: var(--spacing--2xs) var(--spacing--xs);
}
.page button {
	width: fit-content;
	cursor: pointer;
}
.preview {
	width: 100%;
	height: 440px;
	border: 1px solid var(--color--foreground);
}
.page code {
	overflow-wrap: anywhere;
}
</style>
