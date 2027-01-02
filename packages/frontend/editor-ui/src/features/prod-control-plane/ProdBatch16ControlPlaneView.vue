<script setup lang="ts">
import { onMounted, ref } from 'vue';
import {
	BATCH16_FEATURES,
	BATCH16_SSE_ENDPOINT,
	type Batch16FeatureKey,
	type Batch16Record,
	ProdBatch16ControlPlaneClient,
} from './prod-batch16-client';

const activeFeature = ref<Batch16FeatureKey>('f76');
const apiKey = ref('');
const records = ref<Batch16Record[]>([]);
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const statusBanner = ref<string>('Ready');
const jsonDraft = ref(
	JSON.stringify(
		{
			agencyId: 'agency-1',
			templateSlug: 'revops-sync',
			templateVersion: '1.0.0',
			targetWorkspaceIds: ['ws-1', 'ws-2'],
			enforceR22Isolation: true,
		},
		null,
		2,
	),
);

function getClient(): ProdBatch16ControlPlaneClient {
	return new ProdBatch16ControlPlaneClient('', { apiKey: apiKey.value });
}

async function loadRecords(): Promise<void> {
	loading.value = true;
	errorMessage.value = null;
	try {
		records.value = await getClient().list(activeFeature.value);
		statusBanner.value = `Loaded ${records.value.length} records`;
	} catch (err) {
		errorMessage.value = err instanceof Error ? err.message : 'Failed to load records';
	} finally {
		loading.value = false;
	}
}

async function createRecord(): Promise<void> {
	loading.value = true;
	errorMessage.value = null;
	try {
		const parsed = JSON.parse(jsonDraft.value) as Record<string, unknown>;
		await getClient().create(activeFeature.value, parsed);
		statusBanner.value = 'Created record';
		await loadRecords();
	} catch (err) {
		errorMessage.value = err instanceof Error ? err.message : 'Failed to create record';
	} finally {
		loading.value = false;
	}
}

async function updateRecord(record: Batch16Record): Promise<void> {
	loading.value = true;
	errorMessage.value = null;
	try {
		const parsed = JSON.parse(jsonDraft.value) as Record<string, unknown>;
		await getClient().update(activeFeature.value, record.id, {
			...parsed,
			version: record.version,
		});
		statusBanner.value = `Updated ${record.id}`;
		await loadRecords();
	} catch (err) {
		errorMessage.value = err instanceof Error ? err.message : 'Failed to update record';
	} finally {
		loading.value = false;
	}
}

async function deleteRecord(id: string): Promise<void> {
	loading.value = true;
	errorMessage.value = null;
	try {
		await getClient().remove(activeFeature.value, id);
		statusBanner.value = `Deleted ${id}`;
		await loadRecords();
	} catch (err) {
		errorMessage.value = err instanceof Error ? err.message : 'Failed to delete record';
	} finally {
		loading.value = false;
	}
}

onMounted(() => {
	statusBanner.value = `Control plane ready (${BATCH16_SSE_ENDPOINT})`;
});
</script>

<template>
	<section class="prod-batch16-control-plane" data-testid="prod-batch16-view">
		<header>
			<h1>nrj8n Enterprise Control Plane — Batch 16 (R03-F76..R03-F80)</h1>
			<p class="status-banner">{{ statusBanner }}</p>
			<RouterLink to="/prod-control-plane/topology-advisor"
				>Measured workflow topology advisor</RouterLink
			>
		</header>

		<nav aria-label="Batch 16 Features">
			<button
				v-for="feat in BATCH16_FEATURES"
				:key="feat.key"
				type="button"
				:aria-pressed="activeFeature === feat.key"
				@click="
					activeFeature = feat.key;
					loadRecords();
				"
			>
				{{ feat.id }}: {{ feat.title }}
			</button>
		</nav>

		<div class="auth-bar">
			<label>
				API Key
				<input v-model="apiKey" type="password" placeholder="Enter nrj8n API key" />
			</label>
			<button type="button" :disabled="loading" @click="loadRecords">Refresh</button>
		</div>

		<p v-if="errorMessage" role="alert" class="error-banner">{{ errorMessage }}</p>

		<form @submit.prevent="createRecord">
			<label>
				Payload JSON
				<textarea v-model="jsonDraft" rows="8"></textarea>
			</label>
			<button type="submit" :disabled="loading">Create Record</button>
		</form>

		<div v-if="loading" class="loading-state">Loading records...</div>
		<div v-else-if="records.length === 0" class="empty-state">
			No records found for this feature.
		</div>
		<ul v-else class="record-list">
			<li v-for="rec in records" :key="rec.id">
				<span>{{ rec.id }} (v{{ rec.version }})</span>
				<button type="button" @click="updateRecord(rec)">Update</button>
				<button type="button" @click="deleteRecord(rec.id)">Delete</button>
			</li>
		</ul>
	</section>
</template>
