<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { getResourcePermissions } from '@n8n/permissions';
import { ResponseError } from '@n8n/rest-api-client';
import { useRootStore } from '@n8n/stores/useRootStore';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import { fetchNrj8nProjectUsage, type Nrj8nUsageEntry } from './nrj8n-foundation.api';

const rootStore = useRootStore();
const projectsStore = useProjectsStore();
const projectsLoading = ref(true);
const isLoading = ref(false);
const projectId = ref('');
const entries = ref<Nrj8nUsageEntry[]>([]);
const error = ref('');
let requestGeneration = 0;

const projects = computed(() =>
	projectsStore.availableProjects.filter(
		(project) =>
			projectsStore.globalProjectPermissions.update ||
			getResourcePermissions(project.scopes).project.update,
	),
);

async function refresh() {
	const generation = ++requestGeneration;
	const selected = projectId.value;
	// Hide previous project data immediately, including on errors or revocation.
	entries.value = [];
	error.value = '';
	if (!projects.value.some((project) => project.id === selected)) {
		isLoading.value = false;
		return;
	}
	isLoading.value = true;
	try {
		const loaded = await fetchNrj8nProjectUsage(rootStore.restApiContext, selected);
		if (generation === requestGeneration) entries.value = loaded;
	} catch (caught) {
		if (generation !== requestGeneration) return;
		const status = caught instanceof ResponseError ? caught.httpStatusCode : undefined;
		error.value =
			status === 401 || status === 403
				? 'You are not authorized to read this project usage ledger.'
				: status === 404 || status === 503
					? 'Usage ledger is unavailable. The NRJ8N PostgreSQL foundation must be enabled.'
					: 'Could not load project usage. Please retry.';
	} finally {
		if (generation === requestGeneration) isLoading.value = false;
	}
}

watch(projectId, () => {
	void refresh();
});
watch(projects, (available) => {
	if (projectId.value && !available.some((project) => project.id === projectId.value)) {
		projectId.value = '';
	}
});

async function loadProjects() {
	projectsLoading.value = true;
	error.value = '';
	try {
		await projectsStore.getAvailableProjects();
		projectId.value = projects.value[0]?.id ?? '';
	} catch {
		error.value = 'Could not load available projects.';
	} finally {
		projectsLoading.value = false;
	}
}

onMounted(async () => await loadProjects());
onBeforeUnmount(() => {
	requestGeneration += 1;
});
</script>

<template>
	<section :class="$style.page" data-test-id="nrj8n-foundation-usage">
		<header>
			<h1>NRJ8N project usage ledger</h1>
			<p>Read-only audit entries for a project you can administer. Up to 50 recent entries.</p>
		</header>

		<RouterLink :to="{ name: 'ProdBatch1ControlPlane' }">Back to the control plane</RouterLink>

		<p v-if="projectsLoading" role="status">Loading available projects…</p>
		<div v-else :class="$style.toolbar">
			<label for="nrj8n-project">Project</label>
			<select id="nrj8n-project" v-model="projectId" data-test-id="nrj8n-usage-project">
				<option disabled value="">No eligible project selected</option>
				<option v-for="project in projects" :key="project.id" :value="project.id">
					{{ project.name }}
				</option>
			</select>
			<button type="button" :disabled="isLoading || !projectId" @click="refresh">Refresh</button>
		</div>

		<p v-if="error" role="alert">{{ error }}</p>
		<button v-if="error && !projectsLoading && !projectId" type="button" @click="loadProjects">
			Retry projects
		</button>
		<p v-else-if="isLoading" role="status">Loading usage entries…</p>
		<p v-else-if="!projectsLoading && !projectId">
			No project with update permission is available.
		</p>
		<p v-else-if="projectId && entries.length === 0">No usage entries yet.</p>
		<table v-else-if="entries.length" :class="$style.table">
			<caption>
				Recent project usage
			</caption>
			<thead>
				<tr>
					<th scope="col">Time</th>
					<th scope="col">Feature</th>
					<th scope="col">Action</th>
					<th scope="col">Latency</th>
				</tr>
			</thead>
			<tbody>
				<tr v-for="entry in entries" :key="entry.id">
					<td>{{ new Date(entry.createdAt).toLocaleString() }}</td>
					<td>{{ entry.featureId }}</td>
					<td>{{ entry.action }}</td>
					<td>{{ entry.latencyMs }} ms</td>
				</tr>
			</tbody>
		</table>
	</section>
</template>

<style lang="scss" module>
.page {
	display: flex;
	flex-direction: column;
	gap: var(--spacing-m);
	padding: var(--spacing-l);
	color: var(--color-text-dark);
}

.toolbar {
	display: flex;
	align-items: center;
	flex-wrap: wrap;
	gap: var(--spacing-m);
}

.table {
	width: 100%;
	border-collapse: collapse;
}

.table th,
.table td {
	padding: var(--spacing-s);
	text-align: start;
	border-bottom: var(--border-base);
}
</style>
