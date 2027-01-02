<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import {
	BATCH5_FEATURES,
	Batch5ApiError,
	type Batch5FeatureDefinition,
	type Batch5FeatureKey,
	type Batch5HealthResponse,
	type Batch5Record,
	type Batch5RecordStatus,
	ProdBatch5ControlPlaneClient,
} from './prod-batch5-client';

interface Props {
	client?: ProdBatch5ControlPlaneClient;
	baseUrl?: string;
	bearerToken?: string;
	apiKey?: string;
}

const props = defineProps<Props>();

const apiClient = computed(
	() =>
		props.client ??
		new ProdBatch5ControlPlaneClient({
			baseUrl: props.baseUrl,
			auth: {
				bearerToken: props.bearerToken,
				apiKey: props.apiKey,
			},
		}),
);

const activeFeature = ref<Batch5FeatureKey>('f21');
const records = ref<readonly Batch5Record[]>([]);
const totalRecords = ref<number>(0);
const selectedRecord = ref<Batch5Record | null>(null);
const healthState = ref<Batch5HealthResponse | null>(null);
const isLoading = ref<boolean>(false);
const isSubmitting = ref<boolean>(false);
const pendingRecordId = ref<string | null>(null);

const newName = ref<string>('');
const newStatus = ref<Batch5RecordStatus>('active');
const newConfigJson = ref<string>('{}');
const customIdempotencyKey = ref<string>('');

const statusBanner = ref<string | null>(null);
const errorBanner = ref<string | null>(null);

const currentFeatureDefinition = computed<Batch5FeatureDefinition>(() => {
	const found = BATCH5_FEATURES.find((feature) => feature.key === activeFeature.value);
	return found ?? BATCH5_FEATURES[0];
});

const isHealthy = computed<boolean>(() => {
	const status = healthState.value?.status.toLowerCase();
	return status === 'ok' || status === 'healthy';
});

const statusOptions: readonly Batch5RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

function formatError(err: unknown): string {
	if (err instanceof Batch5ApiError) {
		const retryNote =
			err.retryAfterSeconds !== undefined ? ` Retry after ${err.retryAfterSeconds}s.` : '';
		return `[${err.status} ${err.code}] ${err.message}${retryNote}`;
	}
	if (err instanceof Error) {
		return err.message;
	}
	return 'Unexpected control plane error.';
}

function clearBanners(): void {
	statusBanner.value = null;
	errorBanner.value = null;
}

async function refreshHealth(): Promise<void> {
	try {
		healthState.value = await apiClient.value.health(activeFeature.value);
	} catch {
		healthState.value = {
			status: 'degraded',
			feature: activeFeature.value,
		};
	}
}

async function refreshRecords(): Promise<void> {
	if (activeFeature.value === 'f21') {
		records.value = [];
		totalRecords.value = 0;
		healthState.value = null;
		return;
	}
	isLoading.value = true;
	errorBanner.value = null;
	try {
		const [response] = await Promise.all([
			apiClient.value.list(activeFeature.value),
			refreshHealth(),
		]);
		records.value = response.items;
		totalRecords.value = response.total;
	} catch (err: unknown) {
		errorBanner.value = formatError(err);
	} finally {
		isLoading.value = false;
	}
}

async function selectFeature(featureKey: Batch5FeatureKey): Promise<void> {
	if (activeFeature.value === featureKey) {
		return;
	}
	activeFeature.value = featureKey;
	selectedRecord.value = null;
	healthState.value = null;
	clearBanners();
	await refreshRecords();
}

async function handleInspect(record: Batch5Record): Promise<void> {
	clearBanners();
	pendingRecordId.value = record.id;
	try {
		selectedRecord.value = await apiClient.value.get(activeFeature.value, record.id);
	} catch (err: unknown) {
		errorBanner.value = formatError(err);
	} finally {
		pendingRecordId.value = null;
	}
}

function parseConfigJson(raw: string): Record<string, unknown> {
	const trimmed = raw.trim();
	if (trimmed.length === 0) {
		return {};
	}
	const parsed: unknown = JSON.parse(trimmed);
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
		throw new Error('Config must be a valid JSON object.');
	}
	return parsed as Record<string, unknown>;
}

async function handleCreate(): Promise<void> {
	if (activeFeature.value === 'f21') return;
	clearBanners();
	const trimmedName = newName.value.trim();
	if (trimmedName.length === 0) {
		errorBanner.value = 'Record name is required.';
		return;
	}

	let parsedConfig: Record<string, unknown>;
	try {
		parsedConfig = parseConfigJson(newConfigJson.value);
	} catch (err: unknown) {
		errorBanner.value = formatError(err);
		return;
	}

	isSubmitting.value = true;
	try {
		const created = await apiClient.value.create(
			activeFeature.value,
			{
				name: trimmedName,
				status: newStatus.value,
				config: parsedConfig,
			},
			customIdempotencyKey.value.trim().length > 0
				? { idempotencyKey: customIdempotencyKey.value.trim() }
				: undefined,
		);
		newName.value = '';
		newConfigJson.value = '{}';
		customIdempotencyKey.value = '';
		statusBanner.value = `Created "${created.name}" (v${created.version}) in ${currentFeatureDefinition.value.code}.`;
		await refreshRecords();
	} catch (err: unknown) {
		errorBanner.value = formatError(err);
	} finally {
		isSubmitting.value = false;
	}
}

function nextStatusForRecord(current: Batch5RecordStatus): Batch5RecordStatus {
	return current === 'active' ? 'paused' : 'active';
}

async function handleOptimisticUpdate(record: Batch5Record): Promise<void> {
	clearBanners();
	pendingRecordId.value = record.id;
	const targetStatus = nextStatusForRecord(record.status);

	try {
		const updated = await apiClient.value.update(activeFeature.value, record.id, {
			name: record.name,
			status: targetStatus,
			config: record.config,
			version: record.version,
		});
		if (selectedRecord.value?.id === updated.id) {
			selectedRecord.value = updated;
		}
		statusBanner.value = `Updated "${updated.name}" to ${updated.status} (v${updated.version}).`;
		await refreshRecords();
	} catch (err: unknown) {
		errorBanner.value = formatError(err);
	} finally {
		pendingRecordId.value = null;
	}
}

async function handleDelete(record: Batch5Record): Promise<void> {
	clearBanners();
	pendingRecordId.value = record.id;

	try {
		await apiClient.value.remove(activeFeature.value, record.id);
		if (selectedRecord.value?.id === record.id) {
			selectedRecord.value = null;
		}
		statusBanner.value = `Deleted "${record.name}" from ${currentFeatureDefinition.value.code}.`;
		await refreshRecords();
	} catch (err: unknown) {
		errorBanner.value = formatError(err);
	} finally {
		pendingRecordId.value = null;
	}
}

onMounted(async () => {
	await refreshRecords();
});
</script>

<template>
	<section class="prod-batch5-control-plane" data-test-id="prod-batch5-control-plane">
		<header class="control-plane-header">
			<div>
				<h1>Production Control Plane — Batch 5 (R03-F21..R03-F25)</h1>
				<p class="subtitle">
					{{ currentFeatureDefinition.code }}: {{ currentFeatureDefinition.description }}
				</p>
			</div>
			<div class="header-actions">
				<span
					v-if="healthState"
					:class="['health-badge', isHealthy ? 'health-ok' : 'health-degraded']"
					data-test-id="health-badge"
				>
					{{ isHealthy ? 'Healthy' : 'Degraded' }} ({{ healthState.status }})
				</span>
				<button
					type="button"
					class="btn btn-secondary"
					data-test-id="refresh-button"
					:disabled="isLoading"
					@click="refreshRecords"
				>
					{{ isLoading ? 'Refreshing...' : 'Refresh' }}
				</button>
			</div>
		</header>

		<nav class="feature-tabs" role="tablist" aria-label="Batch 5 Control Plane Features">
			<button
				v-for="feature in BATCH5_FEATURES"
				:key="feature.key"
				type="button"
				role="tab"
				:aria-selected="activeFeature === feature.key"
				:data-test-id="`feature-tab-${feature.key}`"
				:class="['feature-tab', { active: activeFeature === feature.key }]"
				@click="selectFeature(feature.key)"
			>
				<span class="tab-code">{{ feature.code }}</span>
				<span class="tab-label">{{ feature.label }}</span>
			</button>
		</nav>
		<p v-if="activeFeature === 'f21'">
			Use the
			<RouterLink :to="{ name: 'Nrj8nNativeEdgeCache' }"
				>native edge cache and live streaming</RouterLink
			>
			for actual authorized route policies and measured benchmarks.
		</p>

		<div
			v-if="isLoading"
			class="banner banner-loading"
			role="status"
			aria-live="polite"
			data-test-id="loading-banner"
		>
			Loading {{ currentFeatureDefinition.code }} records...
		</div>

		<div v-if="errorBanner" class="banner banner-error" role="alert" data-test-id="error-banner">
			{{ errorBanner }}
		</div>

		<div
			v-if="statusBanner"
			class="banner banner-status"
			role="status"
			data-test-id="status-banner"
		>
			{{ statusBanner }}
		</div>

		<form
			v-if="activeFeature !== 'f21'"
			class="create-form"
			data-test-id="create-record-form"
			@submit.prevent="handleCreate"
		>
			<h2>Create {{ currentFeatureDefinition.code }} Record</h2>
			<div class="form-grid">
				<label class="form-field">
					<span>Name</span>
					<input
						v-model="newName"
						type="text"
						data-test-id="create-name-input"
						required
						autocomplete="off"
					/>
				</label>

				<label class="form-field">
					<span>Status</span>
					<select v-model="newStatus" data-test-id="create-status-select">
						<option v-for="option in statusOptions" :key="option" :value="option">
							{{ option }}
						</option>
					</select>
				</label>

				<label class="form-field">
					<span>Idempotency Key (optional)</span>
					<input
						v-model="customIdempotencyKey"
						type="text"
						data-test-id="create-idempotency-input"
						autocomplete="off"
					/>
				</label>

				<label class="form-field form-field-wide">
					<span>Config JSON</span>
					<textarea v-model="newConfigJson" rows="2" data-test-id="create-config-input" />
				</label>
			</div>

			<div class="form-actions">
				<button
					type="submit"
					class="btn btn-primary"
					data-test-id="create-submit-button"
					:disabled="isSubmitting"
				>
					{{ isSubmitting ? 'Creating...' : 'Create Record' }}
				</button>
			</div>
		</form>

		<div v-if="selectedRecord" class="inspector-panel" data-test-id="record-inspector">
			<div class="inspector-header">
				<h3>Record Details: {{ selectedRecord.name }} (v{{ selectedRecord.version }})</h3>
				<button
					type="button"
					class="btn btn-secondary"
					data-test-id="close-inspector-button"
					@click="selectedRecord = null"
				>
					Close
				</button>
			</div>
			<pre class="inspector-json">{{ JSON.stringify(selectedRecord.config, null, 2) }}</pre>
		</div>

		<div v-if="activeFeature !== 'f21'" class="table-container">
			<div class="table-meta">
				<span>
					Endpoint: <code>{{ currentFeatureDefinition.endpoint }}</code> (alias:
					<code>{{ currentFeatureDefinition.aliasEndpoint }}</code
					>)
				</span>
				<span data-test-id="record-count">Total: {{ totalRecords }}</span>
			</div>

			<table class="records-table" data-test-id="records-table">
				<thead>
					<tr>
						<th>ID</th>
						<th>Name</th>
						<th>Status</th>
						<th>Version</th>
						<th>Updated</th>
						<th>Actions</th>
					</tr>
				</thead>
				<tbody>
					<tr v-if="!isLoading && records.length === 0">
						<td colspan="6" class="empty-cell">
							No records found for {{ currentFeatureDefinition.code }}.
						</td>
					</tr>
					<tr v-for="record in records" :key="record.id" :data-test-id="`record-row-${record.id}`">
						<td>
							<code>{{ record.id }}</code>
						</td>
						<td>{{ record.name }}</td>
						<td>
							<span :class="['status-pill', `status-${record.status}`]">
								{{ record.status }}
							</span>
						</td>
						<td>v{{ record.version }}</td>
						<td>{{ record.updatedAt }}</td>
						<td class="actions-cell">
							<button
								type="button"
								class="btn btn-secondary"
								:data-test-id="`inspect-button-${record.id}`"
								:disabled="pendingRecordId === record.id"
								@click="handleInspect(record)"
							>
								Inspect
							</button>
							<button
								type="button"
								class="btn btn-secondary"
								:data-test-id="`update-button-${record.id}`"
								:disabled="pendingRecordId === record.id"
								@click="handleOptimisticUpdate(record)"
							>
								{{ record.status === 'active' ? 'Pause (Lock)' : 'Activate (Lock)' }}
							</button>
							<button
								type="button"
								class="btn btn-danger"
								:data-test-id="`delete-button-${record.id}`"
								:disabled="pendingRecordId === record.id"
								@click="handleDelete(record)"
							>
								Delete
							</button>
						</td>
					</tr>
				</tbody>
			</table>
		</div>
	</section>
</template>

<style scoped>
.prod-batch5-control-plane {
	display: flex;
	flex-direction: column;
	gap: 1rem;
	padding: 1.25rem;
}

.control-plane-header {
	display: flex;
	justify-content: space-between;
	align-items: flex-start;
	gap: 1rem;
}

.header-actions {
	display: flex;
	align-items: center;
	gap: 0.75rem;
}

.health-badge {
	padding: 0.25rem 0.625rem;
	border-radius: 9999px;
	font-size: 0.75rem;
	font-weight: 600;
}

.health-ok {
	background: #dcfce7;
	color: #166534;
}

.health-degraded {
	background: #fef3c7;
	color: #92400e;
}

.subtitle {
	margin: 0.25rem 0 0;
	opacity: 0.8;
}

.feature-tabs {
	display: flex;
	flex-wrap: wrap;
	gap: 0.5rem;
}

.feature-tab {
	display: flex;
	flex-direction: column;
	align-items: flex-start;
	padding: 0.5rem 0.75rem;
	border: 1px solid #cbd5e1;
	border-radius: 0.375rem;
	background: #fff;
	cursor: pointer;
}

.feature-tab.active {
	border-color: #2563eb;
	background: #eff6ff;
}

.tab-code {
	font-weight: 600;
	font-size: 0.75rem;
}

.tab-label {
	font-size: 0.875rem;
}

.banner {
	padding: 0.75rem 1rem;
	border-radius: 0.375rem;
	font-size: 0.875rem;
}

.banner-loading {
	background: #eff6ff;
	border: 1px solid #bfdbfe;
	color: #1e40af;
}

.banner-error {
	background: #fef2f2;
	border: 1px solid #fecaca;
	color: #991b1b;
}

.banner-status {
	background: #f0fdf4;
	border: 1px solid #bbf7d0;
	color: #166534;
}

.create-form {
	border: 1px solid #e2e8f0;
	border-radius: 0.5rem;
	padding: 1rem;
}

.form-grid {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr));
	gap: 0.75rem;
	margin-top: 0.75rem;
}

.form-field {
	display: flex;
	flex-direction: column;
	gap: 0.25rem;
	font-size: 0.875rem;
}

.form-field-wide {
	grid-column: 1 / -1;
}

.form-actions {
	margin-top: 0.75rem;
}

.inspector-panel {
	border: 1px solid #cbd5e1;
	border-radius: 0.5rem;
	padding: 1rem;
	background: #f8fafc;
}

.inspector-header {
	display: flex;
	justify-content: space-between;
	align-items: center;
	margin-bottom: 0.5rem;
}

.inspector-json {
	margin: 0;
	font-size: 0.75rem;
	overflow-x: auto;
}

.table-meta {
	display: flex;
	justify-content: space-between;
	align-items: center;
	margin-bottom: 0.5rem;
	font-size: 0.875rem;
}

.records-table {
	width: 100%;
	border-collapse: collapse;
}

.records-table th,
.records-table td {
	text-align: left;
	padding: 0.5rem 0.75rem;
	border-bottom: 1px solid #e2e8f0;
}

.empty-cell {
	text-align: center;
	opacity: 0.7;
}

.actions-cell {
	display: flex;
	gap: 0.5rem;
}

.btn {
	padding: 0.375rem 0.75rem;
	border-radius: 0.375rem;
	border: 1px solid transparent;
	cursor: pointer;
	font-size: 0.875rem;
}

.btn-primary {
	background: #2563eb;
	color: #fff;
}

.btn-secondary {
	background: #f8fafc;
	border-color: #cbd5e1;
	color: #0f172a;
}

.btn-danger {
	background: #dc2626;
	color: #fff;
}
</style>
