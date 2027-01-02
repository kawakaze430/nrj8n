<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import {
	queryHybrid,
	listIndex,
	registerIndex,
	parseIndex,
	indexProgress,
	type SearchResult,
	type IndexRecord,
} from './nrj8n-hybrid-search.api';

const projects = useProjectsStore();
const available = computed(() => projects.availableProjects);
const project = ref(''),
	indexName = ref(''),
	query = ref(''),
	limit = ref(10),
	lexicalWeight = ref(0.5),
	vectorWeight = ref(0.5);
const documentId = ref(''),
	revision = ref(''),
	offset = ref(0);
const result = ref<SearchResult | null>(null),
	records = ref<IndexRecord[]>([]),
	busy = ref(false),
	error = ref(''),
	notice = ref('');
let generation = 0,
	controller: AbortController | undefined,
	stream: EventSource | null = null,
	mounted = true,
	key = '';
function stopStream() {
	stream?.close();
	stream = null;
}
function reset() {
	generation++;
	controller?.abort();
	controller = undefined;
	stopStream();
	busy.value = false;
	result.value = null;
	records.value = [];
	error.value = '';
	notice.value = '';
	offset.value = 0;
	key = '';
	documentId.value = '';
	revision.value = '';
	query.value = '';
}
watch([project, indexName], reset, { flush: 'sync' });
watch(
	[documentId, revision],
	() => {
		key = '';
	},
	{ flush: 'sync' },
);
watch(
	[query, limit, lexicalWeight, vectorWeight],
	() => {
		result.value = null;
	},
	{ flush: 'sync' },
);
async function work(task: (g: number, scope: string, signal: AbortSignal) => Promise<void>) {
	if (busy.value || !project.value || !indexName.value.trim()) return;
	const g = generation,
		scope = project.value,
		c = new AbortController();
	controller = c;
	busy.value = true;
	error.value = '';
	try {
		await task(g, scope, c.signal);
	} catch (e) {
		if (g === generation && !c.signal.aborted)
			error.value = e instanceof Error ? e.message : 'Search unavailable.';
	} finally {
		if (g === generation) {
			busy.value = false;
			controller = undefined;
		}
	}
}
async function search() {
	const input = {
		indexName: indexName.value,
		query: query.value,
		limit: limit.value,
		lexicalWeight: lexicalWeight.value,
		vectorWeight: vectorWeight.value,
	};
	await work(async (g, scope, signal) => {
		result.value = null;
		const rows = await queryHybrid(scope, input, signal);
		if (
			g === generation &&
			query.value === input.query &&
			limit.value === input.limit &&
			lexicalWeight.value === input.lexicalWeight &&
			vectorWeight.value === input.vectorWeight
		)
			result.value = rows;
	});
}
async function load() {
	const index = indexName.value,
		page = offset.value;
	await work(async (g, scope, signal) => {
		const rows = await listIndex(scope, index, page, signal);
		if (g === generation && offset.value === page) records.value = rows;
	});
}
function apply(row: IndexRecord) {
	records.value = [row, ...records.value.filter((existing) => existing.id !== row.id)].slice(0, 25);
}
function subscribe(row: IndexRecord) {
	stopStream();
	if (row.status === 'indexed') return;
	const g = generation,
		scope = project.value,
		index = indexName.value,
		source = new EventSource(indexProgress(scope, row.id), { withCredentials: true });
	stream = source;
	notice.value = 'Waiting for verified index status.';
	source.addEventListener('progress', (event) => {
		if (g !== generation || stream !== source) return;
		try {
			if (!(event instanceof MessageEvent) || typeof event.data !== 'string')
				throw Error('Invalid progress.');
			const current = parseIndex(JSON.parse(event.data) as unknown, index);
			if (current.id !== row.id) throw Error('Invalid progress identity.');
			const old = records.value.find((x) => x.id === current.id);
			if (!old || current.version >= old.version) apply(current);
			notice.value = 'Verified index status: ' + current.status;
			if (current.status === 'indexed') stopStream();
		} catch {
			stopStream();
			notice.value = 'Invalid progress. Refresh to verify index.';
		}
	});
	source.onerror = () => {
		if (g === generation && stream === source) {
			stopStream();
			notice.value = 'Live progress ended. Refresh to check status.';
		}
	};
}
async function register() {
	const input = {
		indexName: indexName.value,
		documentId: documentId.value,
		revision: revision.value,
	};
	await work(async (g, scope, signal) => {
		if (!key) key = crypto.randomUUID();
		const row = await registerIndex(scope, input, key, signal);
		if (g !== generation) return;
		key = '';
		offset.value = 0;
		apply(row);
		subscribe(row);
	});
}
function previous() {
	if (offset.value >= 25 && !busy.value) {
		offset.value -= 25;
		void load();
	}
}
function next() {
	if (records.value.length === 25 && !busy.value) {
		offset.value += 25;
		void load();
	}
}
onMounted(async () => {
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
	controller?.abort();
	stopStream();
});
</script>

<template>
	<section :class="$style.page" data-test-id="nrj8n-hybrid-search">
		<h1>Hybrid lexical and vector search</h1>
		<p>
			Search the configured workspace index. Only document identities and references authorized by
			the current access policy are shown.
		</p>
		<div :class="$style.controls">
			<label
				>Workspace
				<select v-model="project" data-test-id="search-project">
					<option value="" disabled>Select workspace</option>
					<option v-for="item in available" :key="item.id" :value="item.id">{{ item.name }}</option>
				</select>
			</label>
			<label
				>Index name <input v-model="indexName" maxlength="160" data-test-id="search-index"
			/></label>
		</div>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="busy" role="status">Working…</p>
		<form :class="$style.stack" @submit.prevent="search">
			<h2>Search documents</h2>
			<label
				>Query
				<textarea v-model="query" maxlength="2048" rows="3" required data-test-id="search-query" />
			</label>
			<div :class="$style.controls">
				<label
					>Results <input v-model.number="limit" type="number" min="1" max="50" required
				/></label>
				<label
					>Lexical weight
					<input v-model.number="lexicalWeight" type="number" min="0" max="1" step="0.1" required
				/></label>
				<label
					>Vector weight
					<input v-model.number="vectorWeight" type="number" min="0" max="1" step="0.1" required
				/></label>
				<button type="submit" :disabled="busy || !project || !indexName">Search</button>
			</div>
		</form>
		<div v-if="result" :class="$style.stack" data-test-id="search-results">
			<p role="status">
				{{
					result.mode === 'hybrid'
						? 'Hybrid'
						: result.mode === 'lexical_only'
							? 'Lexical fallback'
							: 'Vector fallback'
				}}
				· {{ result.elapsedMs }} ms
			</p>
			<p v-if="!result.results.length">No authorized matching documents.</p>
			<ol>
				<li v-for="hit in result.results" :key="hit.documentId">
					<strong>{{ hit.documentId }}</strong> · Revision {{ hit.revision }}
					<p>
						Authorized reference: <code>{{ hit.contentRef }}</code>
					</p>
					<small
						>Lexical rank {{ hit.lexicalRank ?? '—' }} · Vector rank {{ hit.vectorRank ?? '—' }} ·
						Score {{ hit.score.toFixed(5) }}</small
					>
				</li>
			</ol>
		</div>
		<form :class="$style.stack" @submit.prevent="register">
			<h2>Register a committed source revision</h2>
			<p>
				Requires index management permission and an authoritative F52 document reference. Raw
				document text is not accepted here.
			</p>
			<label>Document ID <input v-model="documentId" maxlength="160" required /></label>
			<label>Revision <input v-model="revision" maxlength="160" required /></label>
			<button type="submit" :disabled="busy || !project || !indexName">Queue indexing</button>
		</form>
		<h2>Authorized index records</h2>
		<button type="button" :disabled="busy || !project || !indexName" @click="load">
			Refresh index records
		</button>
		<p v-if="notice" role="status">{{ notice }}</p>
		<ul>
			<li v-for="row in records" :key="row.id">
				{{ row.documentId }} / {{ row.revision }} · {{ row.status }}
				<button v-if="row.status !== 'indexed'" type="button" @click="subscribe(row)">
					Watch progress
				</button>
			</li>
		</ul>
		<div :class="$style.controls">
			<button type="button" :disabled="busy || offset === 0" @click="previous">Previous</button>
			<button type="button" :disabled="busy || records.length !== 25" @click="next">Next</button>
		</div>
	</section>
</template>

<style module lang="scss">
.page {
	max-width: 980px;
	margin: 24px auto;
	padding: 24px;
	display: grid;
	gap: 16px;
}
.stack {
	display: grid;
	gap: 10px;
	padding: 16px;
	border: 1px solid var(--border-color);
	border-radius: 8px;
}
.controls {
	display: flex;
	flex-wrap: wrap;
	gap: 12px;
	align-items: end;
}
.page label {
	display: grid;
	gap: 5px;
}
.page input,
.page select,
.page textarea {
	padding: 8px;
	border: 1px solid var(--border-color);
	border-radius: 4px;
}
.page button {
	padding: 8px 12px;
	border: 1px solid var(--border-color);
	border-radius: 4px;
}
.page li {
	margin-block: 10px;
	overflow-wrap: anywhere;
}
</style>
