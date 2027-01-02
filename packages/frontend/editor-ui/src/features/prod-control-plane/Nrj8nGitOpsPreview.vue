<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import WorkflowDiffView from '@/features/workflows/workflowDiff/WorkflowDiffView.vue';
import {
	createGitOpsPreview,
	loadGitOpsPreview,
	requestGitOpsPromotion,
	type GitOpsDiff,
	type GitOpsPreview,
} from './nrj8n-gitops-preview.api';
const projectId = ref(''),
	workflowId = ref(''),
	previewId = ref(''),
	profileRef = ref(''),
	baseRevisionDigest = ref(''),
	targetRevisionDigest = ref(''),
	expectedActiveDigest = ref('');
const preview = ref<GitOpsPreview>(),
	diff = ref<GitOpsDiff>(),
	busy = ref(false),
	error = ref(''),
	notice = ref('');
const scope = computed(() => ({
	projectId: projectId.value.trim(),
	workflowId: workflowId.value.trim(),
	previewId: previewId.value.trim(),
}));
let controller: AbortController | undefined;
function clear() {
	controller?.abort();
	controller = undefined;
	preview.value = undefined;
	diff.value = undefined;
	busy.value = false;
	error.value = '';
	notice.value = '';
}
watch([projectId, workflowId, previewId], clear, { flush: 'sync' });
onBeforeUnmount(clear);
function start() {
	controller?.abort();
	const c = new AbortController();
	controller = c;
	busy.value = true;
	error.value = '';
	notice.value = '';
	return c;
}
function failed(c: AbortController, e: unknown) {
	if (controller === c && !c.signal.aborted)
		error.value = e instanceof Error ? e.message : 'GitOps request failed.';
}
function done(c: AbortController) {
	if (controller === c) busy.value = false;
}
async function refresh() {
	const c = start(),
		s = scope.value;
	preview.value = undefined;
	diff.value = undefined;
	try {
		const value = await loadGitOpsPreview(s, c.signal);
		if (controller === c && !c.signal.aborted) {
			preview.value = value.preview;
			diff.value = value.diff;
		}
	} catch (e) {
		failed(c, e);
	} finally {
		done(c);
	}
}
let createKey = '';
watch(
	[projectId, workflowId, profileRef, baseRevisionDigest, targetRevisionDigest],
	() => {
		createKey = '';
	},
	{ flush: 'sync' },
);
async function create() {
	const c = start(),
		s = scope.value;
	createKey ||= crypto.randomUUID();
	try {
		const id = await createGitOpsPreview(
			s,
			profileRef.value.trim(),
			baseRevisionDigest.value.trim(),
			targetRevisionDigest.value.trim(),
			createKey,
			c.signal,
		);
		if (controller === c && !c.signal.aborted) {
			previewId.value = id;
			await refresh();
			notice.value = 'Preview queued. Wait for native Git worker evidence.';
		}
	} catch (e) {
		failed(c, e);
	} finally {
		done(c);
	}
}
let promotionKey = '';
watch(
	[previewId, projectId, workflowId, expectedActiveDigest],
	() => {
		promotionKey = '';
	},
	{ flush: 'sync' },
);
async function promote() {
	if (preview.value?.status !== 'preview_open') return;
	const c = start(),
		s = scope.value,
		version = preview.value.version;
	promotionKey ||= crypto.randomUUID();
	try {
		await requestGitOpsPromotion(
			s,
			version,
			expectedActiveDigest.value.trim() || null,
			promotionKey,
			c.signal,
		);
		if (controller === c && !c.signal.aborted) {
			await refresh();
			notice.value = 'Canonical promotion requested. This is not a production deployment.';
		}
	} catch (e) {
		failed(c, e);
	} finally {
		done(c);
	}
}
</script>
<template>
	<section class="gitops-page" data-test-id="nrj8n-gitops-preview">
		<h1>GitOps workflow previews</h1>
		<p>
			Review exact canonical revisions, visual workflow changes and the actual Git pull request.
			Deployment remains subject to independent review and canonical production policy.
		</p>
		<form @submit.prevent="refresh">
			<label>Native project ID <input v-model="projectId" required /></label>
			<label>Native workflow ID <input v-model="workflowId" required /></label>
			<label>Preview ID <input v-model="previewId" required /></label>
			<button :disabled="busy" type="submit">Load preview and diff</button>
		</form>
		<form @submit.prevent="create">
			<label>Trusted Git profile <input v-model="profileRef" required /></label>
			<label
				>Base revision SHA-256 <input v-model="baseRevisionDigest" required pattern="[a-f0-9]{64}"
			/></label>
			<label
				>Target revision SHA-256
				<input v-model="targetRevisionDigest" required pattern="[a-f0-9]{64}"
			/></label>
			<button :disabled="busy || !projectId || !workflowId" type="submit">
				Queue isolated Git preview
			</button>
		</form>
		<p v-if="busy" role="status">Waiting for native evidence...</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="notice" role="status">{{ notice }}</p>
		<div v-if="preview">
			<p>Verified preview state: {{ preview.status }} (version {{ preview.version }})</p>
			<a v-if="preview.pullUrl" :href="preview.pullUrl" target="_blank" rel="noopener noreferrer"
				>Open exact Git pull request</a
			>
			<p v-if="preview.headCommit">
				Git head: <code>{{ preview.headCommit }}</code>
			</p>
			<form v-if="preview.status === 'preview_open'" @submit.prevent="promote">
				<label
					>Expected active revision (leave empty only for first deployment)
					<input v-model="expectedActiveDigest" pattern="[a-f0-9]{64}"
				/></label>
				<button :disabled="busy" type="submit">Request reviewed canonical promotion</button>
			</form>
		</div>
		<div v-if="diff">
			<h2>Native workflow side-by-side graph diff</h2>
			<div v-if="diff.source && diff.target" class="graph">
				<WorkflowDiffView
					:source-workflow="diff.source"
					:target-workflow="diff.target"
					source-label="Base revision"
					target-label="Proposed revision"
					show-fullscreen-button
					require-canvas-focus
				/>
			</div>
			<p v-else>Graph metadata is incomplete; use the exact textual artifacts below.</p>
			<h2>{{ diff.format }} artifacts</h2>
			<div class="artifact-columns">
				<div>
					<h3>Base {{ diff.sourceDigest.slice(0, 12) }}</h3>
					<pre>{{ diff.baseArtifact }}</pre>
				</div>
				<div>
					<h3>Proposed {{ diff.targetDigest.slice(0, 12) }}</h3>
					<pre>{{ diff.artifact }}</pre>
				</div>
			</div>
		</div>
	</section>
</template>
<style scoped>
.gitops-page {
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
	gap: 12px;
	align-items: end;
}
label {
	display: flex;
	flex-direction: column;
	gap: 4px;
	min-width: 180px;
}
input {
	padding: 8px;
	max-width: 340px;
}
button {
	padding: 8px;
	cursor: pointer;
}
button:disabled {
	cursor: not-allowed;
}
.graph {
	height: 480px;
	min-height: 300px;
	border: 1px solid var(--color--foreground);
}
.artifact-columns {
	display: grid;
	grid-template-columns: 1fr 1fr;
	gap: 12px;
}
.artifact-columns > div {
	min-width: 0;
}
pre {
	overflow: auto;
	max-height: 420px;
	white-space: pre;
	background: var(--color--background--light-2);
	padding: 12px;
	border: 1px solid var(--color--foreground);
}
</style>
