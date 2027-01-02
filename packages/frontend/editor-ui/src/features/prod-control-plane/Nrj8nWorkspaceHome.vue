<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { useProjectsStore } from '@/features/collaboration/projects/projects.store';
import { VIEWS } from '@/app/constants';
import { PROJECT_AGENTS } from '@/features/agents/constants';
import {
	bootstrap,
	savePreferences,
	ONBOARDING_STEPS,
	type Bootstrap,
	type WebRoute,
	type OnboardingStep,
} from './nrj8n-workspace.api';

const router = useRouter(),
	projects = useProjectsStore(),
	selected = ref(''),
	session = ref<Bootstrap | null>(null),
	loading = ref(false),
	saving = ref(false),
	error = ref('');
let generation = 0;
const accessible = computed(() => projects.availableProjects);
const destinations: Record<WebRoute, string> = {
	'/workflows': 'Workflows',
	'/executions': 'Executions',
	'/credentials': 'Credentials',
	'/ai-agents': 'AI agents',
	'/admin/queues': 'Queue administration',
};
const steps: Record<OnboardingStep, string> = {
	'choose-workspace': 'Choose a workspace',
	'open-workflows': 'Explore workflows',
	'open-credentials': 'Review credentials',
	'open-executions': 'Review executions',
};
const progress = computed(() => session.value?.preferences.completedSteps.length ?? 0);
const availableRoutes = computed(
	() =>
		session.value?.allowedRoutes ?? (['/workflows', '/executions', '/credentials'] as WebRoute[]),
);
function destination(route: WebRoute) {
	switch (route) {
		case '/workflows':
			return { name: VIEWS.PROJECTS_WORKFLOWS, params: { projectId: selected.value } };
		case '/executions':
			return { name: VIEWS.PROJECTS_EXECUTIONS, params: { projectId: selected.value } };
		case '/credentials':
			return { name: VIEWS.PROJECTS_CREDENTIALS, params: { projectId: selected.value } };
		case '/ai-agents':
			return router.hasRoute(PROJECT_AGENTS)
				? { name: PROJECT_AGENTS, params: { projectId: selected.value } }
				: null;
		case '/admin/queues':
			return router.hasRoute(VIEWS.WORKER_VIEW) ? { name: VIEWS.WORKER_VIEW } : null;
	}
}
async function refresh() {
	const token = ++generation,
		id = selected.value;
	session.value = null;
	error.value = '';
	saving.value = false;
	if (!accessible.value.some((p) => p.id === id)) {
		loading.value = false;
		return;
	}
	loading.value = true;
	try {
		const result = await bootstrap(id);
		if (token === generation) session.value = result;
	} catch {
		if (token === generation)
			error.value =
				'Workspace preferences are unavailable. Native workflows, credentials and executions are still accessible.';
	} finally {
		if (token === generation) loading.value = false;
	}
}
watch(selected, () => {
	void refresh();
});
watch(accessible, (list) => {
	if (selected.value && !list.some((p) => p.id === selected.value)) {
		selected.value = '';
		session.value = null;
	}
});
onMounted(async () => {
	try {
		await projects.getAvailableProjects();
		selected.value = accessible.value[0]?.id ?? '';
	} catch {
		error.value = 'Unable to load your workspaces.';
	}
});
onBeforeUnmount(() => {
	generation++;
});
async function persist(activeRoute: WebRoute, step?: OnboardingStep) {
	if (!session.value || saving.value) return;
	const snapshot = session.value,
		id = selected.value,
		token = generation;
	const completed = step
		? [...new Set([...snapshot.preferences.completedSteps, step])]
		: snapshot.preferences.completedSteps;
	const optimistic = { activeRoute, completedSteps: completed };
	saving.value = true;
	session.value = { ...snapshot, preferences: optimistic };
	error.value = '';
	try {
		const result = await savePreferences(
			id,
			snapshot.version,
			optimistic,
			Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
				byte.toString(16).padStart(2, '0'),
			).join(''),
		);
		if (token === generation) session.value = { ...snapshot, ...result };
	} catch {
		if (token === generation) {
			session.value = snapshot;
			error.value = 'Preference update failed. Previous preferences restored. Retry or refresh.';
		}
	} finally {
		if (token === generation) saving.value = false;
	}
}
async function markStep(step: OnboardingStep) {
	if (session.value) await persist(session.value.preferences.activeRoute, step);
}
async function visit(route: WebRoute) {
	const next = destination(route);
	if (!next || !selected.value) return;
	const token = generation,
		step =
			route === '/workflows'
				? 'open-workflows'
				: route === '/credentials'
					? 'open-credentials'
					: route === '/executions'
						? 'open-executions'
						: undefined;
	await persist(route, step);
	if (token === generation) await router.push(next);
}
</script>
<template>
	<section :class="$style.page" data-test-id="nrj8n-workspace-home">
		<header>
			<h1>Workspace home</h1>
			<p>
				Manage your independent n8n workspace using its native tools. Press Ctrl+K or Cmd+K to open
				the existing command palette.
			</p>
		</header>
		<div :class="$style.toolbar">
			<label for="nrj8n-workspace">Workspace</label
			><select id="nrj8n-workspace" v-model="selected">
				<option value="" disabled>Select a workspace</option>
				<option v-for="project in accessible" :key="project.id" :value="project.id">
					{{ project.name }}
				</option></select
			><button type="button" :disabled="loading || !selected" @click="refresh">Refresh</button>
		</div>
		<p v-if="loading" role="status">Loading workspace preferences…</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="session" role="status">{{ session.degradedBanner }}</p>
		<nav v-if="selected" aria-label="Native workspace tools" :class="$style.grid">
			<button
				v-for="route in availableRoutes"
				:key="route"
				type="button"
				:disabled="!destination(route) || saving"
				@click="visit(route)"
			>
				{{ destinations[route] }}
			</button>
			<RouterLink :to="{ name: VIEWS.PERSONAL_SETTINGS }">Account and sign-in settings</RouterLink>
			<RouterLink :to="{ name: VIEWS.USAGE }">Native usage and plan</RouterLink>
		</nav>
		<section v-if="session" aria-labelledby="nrj8n-onboarding">
			<h2 id="nrj8n-onboarding">Getting started</h2>
			<progress
				:value="progress"
				:max="ONBOARDING_STEPS.length"
				aria-label="Getting started progress"
			/>
			<p>{{ progress }} of {{ ONBOARDING_STEPS.length }} steps complete</p>
			<ul>
				<li v-for="step in ONBOARDING_STEPS" :key="step">
					<label
						><input
							type="checkbox"
							:checked="session.preferences.completedSteps.includes(step)"
							:disabled="saving || session.preferences.completedSteps.includes(step)"
							@change="markStep(step)"
						/>{{ steps[step] }}</label
					>
				</li>
			</ul>
		</section>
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
	gap: var(--spacing-s);
}
.grid {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr));
	gap: var(--spacing-m);
}
.grid button,
.grid a,
.toolbar button,
.toolbar select {
	min-height: 44px;
	padding: var(--spacing-s);
	border: var(--border-base);
	border-radius: var(--border-radius-base);
}
.page button:focus-visible,
.page a:focus-visible,
.page select:focus-visible,
.page input:focus-visible {
	outline: 2px solid currentColor;
	outline-offset: 3px;
}
.page li {
	margin-block: var(--spacing-s);
}
</style>
