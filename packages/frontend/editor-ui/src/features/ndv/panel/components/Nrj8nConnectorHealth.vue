<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import {
	knownConnector,
	fetchConnectorHealth,
	type ConnectorHealthSnapshot,
} from './nrj8n-connector-health.api';
const props = defineProps<{ projectId?: string; nodeType?: string; credentialIds: string[] }>();
const connectorId = computed(() => knownConnector(props.nodeType)),
	credentialId = computed(() =>
		props.credentialIds.length === 1 ? props.credentialIds[0] : undefined,
	);
const selected = computed(() => !!props.projectId && !!connectorId.value && !!credentialId.value);
const health = ref<ConnectorHealthSnapshot | null>(null),
	loading = ref(false),
	failed = ref(false);
let generation = 0,
	controller: AbortController | undefined,
	timer: ReturnType<typeof setTimeout> | undefined;
const labels: Record<ConnectorHealthSnapshot['health'], string> = {
	unavailable: 'Evidence unavailable',
	degraded: 'Contract failures',
	'rate-limited': 'Upstream rate budget exhausted',
	'observed-healthy': 'Last signed contract passed',
	'deprecated-to-mcp': 'Deprecated to MCP/HTTP',
};
async function refresh() {
	const token = ++generation;
	controller?.abort();
	if (timer !== undefined) clearTimeout(timer);
	health.value = null;
	failed.value = false;
	const p = props.projectId,
		c = connectorId.value,
		id = credentialId.value;
	if (!p || !c || !id) {
		loading.value = false;
		return;
	}
	controller = new AbortController();
	loading.value = true;
	try {
		const next = await fetchConnectorHealth(p, c, id, controller.signal);
		if (token === generation) health.value = next;
	} catch {
		if (token === generation) failed.value = true;
	} finally {
		if (token === generation) {
			loading.value = false;
			timer = setTimeout(() => {
				void refresh();
			}, 60000);
		}
	}
}
watch(
	() => [props.projectId, connectorId.value, credentialId.value],
	() => {
		void refresh();
	},
	{ immediate: true },
);
onBeforeUnmount(() => {
	generation++;
	controller?.abort();
	if (timer !== undefined) clearTimeout(timer);
});
</script>
<template>
	<div
		v-if="selected"
		:class="$style.badge"
		role="status"
		aria-live="polite"
		data-test-id="nrj8n-connector-health"
	>
		<span>Connector {{ connectorId }}:</span>
		<span v-if="loading">Checking evidence…</span>
		<span v-else-if="failed || !health">Not configured or unavailable</span>
		<template v-else>
			<span>{{ labels[health.health] }}</span>
			<span v-if="health.passRate !== null"
				>Contract tests {{ (health.passRate * 100).toFixed(1) }}%</span
			>
			<span v-if="health.rateLimit"
				>{{ health.rateLimit.remaining }} / {{ health.rateLimit.limit }} budget · resets
				{{ new Date(health.rateLimit.resetAtMs).toLocaleTimeString() }}</span
			>
			<span v-else>Rate budget unknown</span>
			<span v-if="health.observedAtMs !== null"
				>Observed {{ new Date(health.observedAtMs).toLocaleString() }}</span
			>
		</template>
		<button type="button" :disabled="loading" @click="refresh">Refresh</button>
	</div>
</template>
<style lang="scss" module>
.badge {
	display: flex;
	align-items: center;
	flex-wrap: wrap;
	gap: var(--spacing--xs);
	padding: var(--spacing--xs) var(--spacing--sm);
	background: var(--ndv--background--color);
	color: var(--color--text);
	border-bottom: var(--border);
}
.badge button {
	min-height: 32px;
	margin-inline-start: auto;
	padding-inline: var(--spacing--sm);
	border: var(--border);
	border-radius: var(--radius--sm);
}
.badge button:focus-visible {
	outline: 2px solid currentColor;
}
</style>
