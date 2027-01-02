<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import {
	BATCH2_FEATURES,
	type Batch2FeatureMeta,
	type Batch2FeatureSlug,
	type ControlPlaneRecord,
	ProdBatch2Client,
} from './prod-batch2-client';

type AuthMode = 'bearer' | 'api-key';
type ViewStatus = 'idle' | 'loading' | 'empty' | 'error' | 'degraded' | 'success';

const props = withDefaults(
	defineProps<{
		baseUrl?: string;
		client?: ProdBatch2Client;
	}>(),
	{
		baseUrl: '',
		client: undefined,
	},
);

const clientInstance = props.client ?? new ProdBatch2Client({ baseUrl: props.baseUrl });

const activeSlug = ref<Batch2FeatureSlug>('r03-f06');
const authMode = ref<AuthMode>('bearer');
const authSecret = ref<string>('');

const records = ref<ControlPlaneRecord[]>([]);
const viewStatus = ref<ViewStatus>('idle');
const statusMessage = ref<string>('');
const errorCode = ref<string>('');
const errorStatus = ref<number | null>(null);
const degradedFallbackUsed = ref<boolean>(false);

const createName = ref<string>('');
const createStatus = ref<string>('active');
const createConfigJson = ref<string>('{}');
const idempotencyKey = ref<string>(createDefaultIdempotencyKey());

const editingRecordId = ref<string | null>(null);
const editName = ref<string>('');
const editStatus = ref<string>('active');
const editConfigJson = ref<string>('{}');
const editExpectedVersion = ref<number>(1);

const activeFeature = computed<Batch2FeatureMeta>(() => {
	const found = BATCH2_FEATURES.find((feature) => feature.slug === activeSlug.value);
	return found ?? BATCH2_FEATURES[0];
});

const sseStreamUrl = computed<string>(() => clientInstance.getSseStreamUrl(activeSlug.value));

function createDefaultIdempotencyKey(): string {
	if (
		typeof globalThis.crypto !== 'undefined' &&
		typeof globalThis.crypto.randomUUID === 'function'
	) {
		return globalThis.crypto.randomUUID();
	}
	return `idem-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function regenerateIdempotencyKey(): void {
	idempotencyKey.value = createDefaultIdempotencyKey();
}

function syncClientAuth(): void {
	const secret = authSecret.value.trim();
	if (authMode.value === 'bearer') {
		clientInstance.setAuth({ bearerToken: secret });
	} else {
		clientInstance.setAuth({ apiKey: secret });
	}
}

function parseConfigJson(
	raw: string,
): { ok: true; value: Record<string, unknown> } | { ok: false; message: string } {
	try {
		const parsed: unknown = JSON.parse(raw);
		if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
			return { ok: false, message: 'Config must be a JSON object.' };
		}
		return { ok: true, value: parsed as Record<string, unknown> };
	} catch {
		return { ok: false, message: 'Config must be valid JSON.' };
	}
}

function setErrorState(code: string, message: string, status: number | null): void {
	viewStatus.value = 'error';
	errorCode.value = code;
	statusMessage.value = message;
	errorStatus.value = status;
}

async function refreshRecords(): Promise<void> {
	syncClientAuth();
	viewStatus.value = 'loading';
	errorCode.value = '';
	errorStatus.value = null;
	statusMessage.value = `Loading ${activeFeature.value.code} records...`;

	const result = await clientInstance.listRecords(activeSlug.value);
	degradedFallbackUsed.value = Boolean(result.degradedFallbackUsed);

	if (!result.ok) {
		setErrorState(
			result.errorCode ?? 'REQUEST_FAILED',
			result.errorMessage ?? 'Failed to load records.',
			result.status,
		);
		return;
	}

	const items = result.data ?? [];
	records.value = items;

	if (result.degradedFallbackUsed) {
		viewStatus.value = 'degraded';
		statusMessage.value = `Loaded ${items.length} record(s) using degraded fallback storage.`;
	} else if (items.length === 0) {
		viewStatus.value = 'empty';
		statusMessage.value = `No ${activeFeature.value.code} records found.`;
	} else {
		viewStatus.value = 'success';
		statusMessage.value = `Loaded ${items.length} ${activeFeature.value.code} record(s).`;
	}
}

async function selectFeature(slug: Batch2FeatureSlug): Promise<void> {
	if (activeSlug.value === slug) {
		return;
	}
	activeSlug.value = slug;
	editingRecordId.value = null;
	regenerateIdempotencyKey();
	await refreshRecords();
}

async function handleCreate(): Promise<void> {
	const name = createName.value.trim();
	if (name.length === 0) {
		setErrorState('VALIDATION_ERROR', 'Record name is required.', null);
		return;
	}

	const parsedConfig = parseConfigJson(createConfigJson.value);
	if (!parsedConfig.ok) {
		setErrorState('VALIDATION_ERROR', parsedConfig.message, null);
		return;
	}

	syncClientAuth();
	viewStatus.value = 'loading';
	errorCode.value = '';
	errorStatus.value = null;
	statusMessage.value = `Creating ${activeFeature.value.code} record...`;

	const result = await clientInstance.createRecord(
		activeSlug.value,
		{
			name,
			status: createStatus.value,
			config: parsedConfig.value,
		},
		idempotencyKey.value,
	);
	degradedFallbackUsed.value = Boolean(result.degradedFallbackUsed);

	if (!result.ok) {
		setErrorState(
			result.errorCode ?? 'CREATE_FAILED',
			result.errorMessage ?? 'Failed to create record.',
			result.status,
		);
		return;
	}

	if (result.data) {
		records.value = [result.data, ...records.value.filter((item) => item.id !== result.data?.id)];
	}
	createName.value = '';
	createConfigJson.value = '{}';
	regenerateIdempotencyKey();

	if (result.degradedFallbackUsed) {
		viewStatus.value = 'degraded';
		statusMessage.value = `Created record in degraded fallback mode (HTTP ${result.status}).`;
	} else {
		viewStatus.value = 'success';
		statusMessage.value = `Created ${activeFeature.value.code} record (HTTP ${result.status}).`;
	}
}

function startEdit(record: ControlPlaneRecord): void {
	editingRecordId.value = record.id;
	editName.value = record.name;
	editStatus.value = record.status;
	editConfigJson.value = JSON.stringify(record.config, null, 2);
	editExpectedVersion.value = record.version;
}

function cancelEdit(): void {
	editingRecordId.value = null;
}

async function handleUpdate(recordId: string): Promise<void> {
	const name = editName.value.trim();
	if (name.length === 0) {
		setErrorState('VALIDATION_ERROR', 'Updated record name is required.', null);
		return;
	}

	const parsedConfig = parseConfigJson(editConfigJson.value);
	if (!parsedConfig.ok) {
		setErrorState('VALIDATION_ERROR', parsedConfig.message, null);
		return;
	}

	syncClientAuth();
	viewStatus.value = 'loading';
	errorCode.value = '';
	errorStatus.value = null;
	statusMessage.value = `Updating record ${recordId} (v${editExpectedVersion.value})...`;

	const result = await clientInstance.updateRecord(activeSlug.value, recordId, {
		name,
		status: editStatus.value,
		config: parsedConfig.value,
		expectedVersion: editExpectedVersion.value,
	});
	degradedFallbackUsed.value = Boolean(result.degradedFallbackUsed);

	if (!result.ok) {
		setErrorState(
			result.errorCode ?? 'UPDATE_FAILED',
			result.errorMessage ?? 'Failed to update record.',
			result.status,
		);
		return;
	}

	if (result.data) {
		records.value = records.value.map((item) =>
			item.id === recordId && result.data ? result.data : item,
		);
	}
	editingRecordId.value = null;

	if (result.degradedFallbackUsed) {
		viewStatus.value = 'degraded';
		statusMessage.value = `Updated record ${recordId} in degraded fallback mode.`;
	} else {
		viewStatus.value = 'success';
		statusMessage.value = `Updated record ${recordId} with optimistic lock check.`;
	}
}

async function handleDelete(recordId: string): Promise<void> {
	syncClientAuth();
	viewStatus.value = 'loading';
	errorCode.value = '';
	errorStatus.value = null;
	statusMessage.value = `Deleting record ${recordId}...`;

	const result = await clientInstance.deleteRecord(activeSlug.value, recordId);
	degradedFallbackUsed.value = Boolean(result.degradedFallbackUsed);

	if (!result.ok) {
		setErrorState(
			result.errorCode ?? 'DELETE_FAILED',
			result.errorMessage ?? 'Failed to delete record.',
			result.status,
		);
		return;
	}

	records.value = records.value.filter((item) => item.id !== recordId);
	if (editingRecordId.value === recordId) {
		editingRecordId.value = null;
	}

	if (result.degradedFallbackUsed) {
		viewStatus.value = 'degraded';
		statusMessage.value = `Deleted record ${recordId} in degraded fallback mode.`;
	} else if (records.value.length === 0) {
		viewStatus.value = 'empty';
		statusMessage.value = `Deleted record ${recordId}. No remaining records.`;
	} else {
		viewStatus.value = 'success';
		statusMessage.value = `Deleted record ${recordId}.`;
	}
}

onMounted(() => {
	void refreshRecords();
});
</script>

<template>
	<section class="prod-batch2-control-plane" data-testid="prod-batch2-control-plane">
		<header class="control-plane-header">
			<div>
				<h1>Production Control Plane — Batch 2 (R03-F06 to R03-F10)</h1>
				<p class="subtitle">{{ activeFeature.description }}</p>
			</div>
			<div class="sse-meta">
				<RouterLink :to="{ name: 'Nrj8nQueueAutoscaling' }">Dedicated queue autoscaling</RouterLink>
				<span class="sse-label">SSE Stream:</span>
				<code data-testid="sse-stream-url">{{ sseStreamUrl }}</code>
			</div>
		</header>

		<nav class="feature-tabs" role="tablist" aria-label="Batch 2 Control Plane Features">
			<button
				v-for="feature in BATCH2_FEATURES"
				:key="feature.slug"
				type="button"
				role="tab"
				:aria-selected="activeSlug === feature.slug"
				:class="['tab-button', { active: activeSlug === feature.slug }]"
				:data-testid="`tab-${feature.slug}`"
				@click="selectFeature(feature.slug)"
			>
				<strong>{{ feature.code }}</strong>
				<span>{{ feature.title }}</span>
			</button>
		</nav>

		<section class="auth-bar" aria-label="Authentication Configuration">
			<label class="field-group">
				<span>Auth Method</span>
				<select v-model="authMode" data-testid="auth-mode-select" @change="syncClientAuth">
					<option value="bearer">Authorization: Bearer</option>
					<option value="api-key">X-N8N-API-KEY</option>
				</select>
			</label>
			<label class="field-group grow">
				<span>{{ authMode === 'bearer' ? 'Bearer Token' : 'API Key' }}</span>
				<input
					v-model="authSecret"
					type="password"
					autocomplete="off"
					:placeholder="
						authMode === 'bearer' ? 'Paste bearer JWT or session token' : 'Paste X-N8N-API-KEY'
					"
					data-testid="auth-secret-input"
					@change="syncClientAuth"
				/>
			</label>
			<button
				type="button"
				class="btn-secondary"
				data-testid="refresh-button"
				@click="refreshRecords"
			>
				Refresh
			</button>
		</section>

		<div
			v-if="viewStatus === 'loading'"
			class="status-banner status-loading"
			role="status"
			data-testid="state-loading"
		>
			{{ statusMessage }}
		</div>
		<div
			v-else-if="viewStatus === 'error'"
			class="status-banner status-error"
			role="alert"
			data-testid="state-error"
		>
			<strong
				>Error ({{ errorCode }}<span v-if="errorStatus !== null"> / HTTP {{ errorStatus }}</span
				>):</strong
			>
			{{ statusMessage }}
		</div>
		<div
			v-else-if="viewStatus === 'degraded' || degradedFallbackUsed"
			class="status-banner status-degraded"
			role="status"
			data-testid="state-degraded"
		>
			<strong>Degraded Fallback Active:</strong> {{ statusMessage }}
		</div>
		<div
			v-else-if="viewStatus === 'empty'"
			class="status-banner status-empty"
			role="status"
			data-testid="state-empty"
		>
			{{ statusMessage }}
		</div>
		<div
			v-else-if="viewStatus === 'success'"
			class="status-banner status-success"
			role="status"
			data-testid="state-success"
		>
			{{ statusMessage }}
		</div>

		<form class="create-form" data-testid="create-record-form" @submit.prevent="handleCreate">
			<h2>Create {{ activeFeature.code }} Record</h2>
			<div class="form-grid">
				<label class="field-group">
					<span>Name</span>
					<input
						v-model="createName"
						type="text"
						required
						placeholder="e.g. primary-policy"
						data-testid="create-name-input"
					/>
				</label>
				<label class="field-group">
					<span>Status</span>
					<select v-model="createStatus" data-testid="create-status-select">
						<option value="active">active</option>
						<option value="paused">paused</option>
						<option value="draining">draining</option>
					</select>
				</label>
				<label class="field-group">
					<span>Idempotency-Key</span>
					<div class="inline-row">
						<input
							v-model="idempotencyKey"
							type="text"
							required
							data-testid="create-idempotency-key-input"
						/>
						<button type="button" class="btn-secondary" @click="regenerateIdempotencyKey">
							New Key
						</button>
					</div>
				</label>
			</div>
			<label class="field-group">
				<span>Config (JSON)</span>
				<textarea v-model="createConfigJson" rows="3" data-testid="create-config-input" />
			</label>
			<div class="form-actions">
				<button type="submit" class="btn-primary" data-testid="create-submit-button">
					Create Record
				</button>
			</div>
		</form>

		<section class="records-section">
			<div class="section-header">
				<h2>{{ activeFeature.code }} Records ({{ records.length }})</h2>
				<span class="endpoint-pill">{{ activeFeature.endpoint }}</span>
			</div>

			<table v-if="records.length > 0" class="records-table" data-testid="records-table">
				<thead>
					<tr>
						<th>ID</th>
						<th>Name</th>
						<th>Status</th>
						<th>Version</th>
						<th>Config</th>
						<th>Actions</th>
					</tr>
				</thead>
				<tbody>
					<tr v-for="record in records" :key="record.id" :data-testid="`record-row-${record.id}`">
						<td>
							<code>{{ record.id }}</code>
						</td>
						<td>
							<input
								v-if="editingRecordId === record.id"
								v-model="editName"
								type="text"
								:data-testid="`edit-name-${record.id}`"
							/>
							<span v-else>{{ record.name }}</span>
						</td>
						<td>
							<select
								v-if="editingRecordId === record.id"
								v-model="editStatus"
								:data-testid="`edit-status-${record.id}`"
							>
								<option value="active">active</option>
								<option value="paused">paused</option>
								<option value="draining">draining</option>
							</select>
							<span v-else>{{ record.status }}</span>
						</td>
						<td>
							<span :data-testid="`record-version-${record.id}`">v{{ record.version }}</span>
						</td>
						<td>
							<textarea
								v-if="editingRecordId === record.id"
								v-model="editConfigJson"
								rows="2"
								:data-testid="`edit-config-${record.id}`"
							/>
							<code v-else>{{ JSON.stringify(record.config) }}</code>
						</td>
						<td class="actions-cell">
							<template v-if="editingRecordId === record.id">
								<button
									type="button"
									class="btn-primary"
									:data-testid="`save-update-${record.id}`"
									@click="handleUpdate(record.id)"
								>
									Save (Lock v{{ editExpectedVersion }})
								</button>
								<button type="button" class="btn-secondary" @click="cancelEdit">Cancel</button>
							</template>
							<template v-else>
								<button
									type="button"
									class="btn-secondary"
									:data-testid="`start-edit-${record.id}`"
									@click="startEdit(record)"
								>
									Update
								</button>
								<button
									type="button"
									class="btn-danger"
									:data-testid="`delete-${record.id}`"
									@click="handleDelete(record.id)"
								>
									Delete
								</button>
							</template>
						</td>
					</tr>
				</tbody>
			</table>
		</section>
	</section>
</template>

<style scoped>
.prod-batch2-control-plane {
	display: flex;
	flex-direction: column;
	gap: 1rem;
	padding: 1.25rem;
	font-family:
		system-ui,
		-apple-system,
		sans-serif;
}

.control-plane-header {
	display: flex;
	justify-content: space-between;
	align-items: flex-start;
	gap: 1rem;
	flex-wrap: wrap;
}

.subtitle {
	margin: 0.25rem 0 0;
	color: #555;
}

.sse-meta {
	display: flex;
	align-items: center;
	gap: 0.5rem;
	font-size: 0.875rem;
}

.feature-tabs {
	display: flex;
	flex-wrap: wrap;
	gap: 0.5rem;
}

.tab-button {
	display: flex;
	flex-direction: column;
	align-items: flex-start;
	padding: 0.5rem 0.75rem;
	border: 1px solid #d0d7de;
	border-radius: 6px;
	background: #fff;
	cursor: pointer;
}

.tab-button.active {
	border-color: #2563eb;
	background: #eff6ff;
}

.auth-bar,
.create-form,
.records-section {
	border: 1px solid #e5e7eb;
	border-radius: 8px;
	padding: 1rem;
	background: #fff;
}

.auth-bar {
	display: flex;
	align-items: flex-end;
	gap: 0.75rem;
	flex-wrap: wrap;
}

.form-grid {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
	gap: 0.75rem;
	margin-bottom: 0.75rem;
}

.field-group {
	display: flex;
	flex-direction: column;
	gap: 0.25rem;
}

.field-group.grow {
	flex: 1;
	min-width: 220px;
}

.inline-row {
	display: flex;
	gap: 0.5rem;
}

.status-banner {
	padding: 0.75rem 1rem;
	border-radius: 6px;
	font-size: 0.9rem;
}

.status-loading {
	background: #eff6ff;
	border: 1px solid #93c5fd;
	color: #1e3a8a;
}

.status-error {
	background: #fef2f2;
	border: 1px solid #fca5a5;
	color: #991b1b;
}

.status-degraded {
	background: #fffbeb;
	border: 1px solid #fcd34d;
	color: #92400e;
}

.status-empty {
	background: #f9fafb;
	border: 1px solid #d1d5db;
	color: #374151;
}

.status-success {
	background: #f0fdf4;
	border: 1px solid #86efac;
	color: #166534;
}

.section-header {
	display: flex;
	justify-content: space-between;
	align-items: center;
	margin-bottom: 0.75rem;
}

.endpoint-pill {
	font-family: monospace;
	font-size: 0.8rem;
	background: #f3f4f6;
	padding: 0.25rem 0.5rem;
	border-radius: 4px;
}

.records-table {
	width: 100%;
	border-collapse: collapse;
}

.records-table th,
.records-table td {
	border-bottom: 1px solid #e5e7eb;
	padding: 0.5rem;
	text-align: left;
	vertical-align: top;
}

.actions-cell {
	display: flex;
	gap: 0.5rem;
	flex-wrap: wrap;
}

.btn-primary,
.btn-secondary,
.btn-danger {
	padding: 0.4rem 0.75rem;
	border-radius: 5px;
	border: 1px solid transparent;
	cursor: pointer;
}

.btn-primary {
	background: #2563eb;
	color: #fff;
}

.btn-secondary {
	background: #f3f4f6;
	border-color: #d1d5db;
	color: #111827;
}

.btn-danger {
	background: #dc2626;
	color: #fff;
}
</style>
