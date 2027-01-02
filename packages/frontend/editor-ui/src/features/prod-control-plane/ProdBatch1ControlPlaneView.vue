<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import {
	BATCH1_FEATURES,
	type AuthMode,
	type Batch1FeatureDefinition,
	type Batch1FeatureSlug,
	type ControlPlaneRecord,
	type CreateRecordInput,
	type JsonObject,
	ProdBatch1Client,
} from './prod-batch1-client';

interface ErrorEnvelopeState {
	readonly status: number;
	readonly errorCode: string;
	readonly errorMessage: string;
}

interface SseLogEntry {
	readonly id: number;
	readonly timestamp: string;
	readonly payload: string;
}

const props = withDefaults(
	defineProps<{
		baseUrl?: string;
		initialApiKey?: string;
		initialBearerToken?: string;
		initialFeature?: Batch1FeatureSlug;
	}>(),
	{
		baseUrl: '',
		initialApiKey: '',
		initialBearerToken: '',
		initialFeature: 'r03-f01',
	},
);

const activeSlug = ref<Batch1FeatureSlug>(props.initialFeature);
const authMode = ref<AuthMode>(props.initialBearerToken ? 'bearer' : 'apiKey');
const apiKeyInput = ref<string>(props.initialApiKey);
const bearerTokenInput = ref<string>(props.initialBearerToken);

const records = ref<ControlPlaneRecord[]>([]);
const isLoading = ref<boolean>(false);
const isSubmitting = ref<boolean>(false);
const errorEnvelope = ref<ErrorEnvelopeState | null>(null);
const degradedFallbackUsed = ref<boolean>(false);
const successBanner = ref<string | null>(null);

const idempotencyKeyInput = ref<string>(generateIdempotencyKey());
const createPayloadText = ref<string>(
	JSON.stringify(
		{
			name: 'prod-control-plane-entry',
			status: 'active',
			payload: {
				region: 'us-east-1',
				retries: 3,
			},
		},
		null,
		2,
	),
);
const payloadParseError = ref<string | null>(null);

const sseDrawerOpen = ref<boolean>(false);
const sseTargetRecord = ref<ControlPlaneRecord | null>(null);
const sseStreamUrl = ref<string>('');
const sseStatus = ref<'idle' | 'connecting' | 'open' | 'error' | 'closed'>('idle');
const sseEvents = ref<SseLogEntry[]>([]);
let activeEventSource: EventSource | null = null;
let sseSequence = 0;

const client = new ProdBatch1Client({
	baseUrl: props.baseUrl,
	auth:
		authMode.value === 'bearer'
			? { bearerToken: bearerTokenInput.value }
			: { apiKey: apiKeyInput.value },
});

const activeFeature = computed<Batch1FeatureDefinition>(() => {
	const found = BATCH1_FEATURES.find((feature) => feature.slug === activeSlug.value);
	return found ?? BATCH1_FEATURES[0];
});

const uiState = computed<'loading' | 'error' | 'empty' | 'success'>(() => {
	if (isLoading.value) {
		return 'loading';
	}
	if (errorEnvelope.value !== null) {
		return 'error';
	}
	if (records.value.length === 0) {
		return 'empty';
	}
	return 'success';
});

function generateIdempotencyKey(): string {
	if (typeof globalThis.crypto?.randomUUID === 'function') {
		return `idem-${globalThis.crypto.randomUUID()}`;
	}
	return `idem-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function syncClientAuth(): void {
	if (authMode.value === 'bearer') {
		client.setAuth({ bearerToken: bearerTokenInput.value });
	} else {
		client.setAuth({ apiKey: apiKeyInput.value });
	}
}

function formatErrorLabel(status: number): string {
	switch (status) {
		case 401:
			return '401 Unauthorized';
		case 403:
			return '403 Forbidden';
		case 409:
			return '409 Optimistic-Lock Conflict';
		case 429:
			return '429 Rate Limited';
		default:
			return status > 0 ? `HTTP ${status}` : 'Network Error';
	}
}

async function loadRecords(): Promise<void> {
	syncClientAuth();
	isLoading.value = true;
	errorEnvelope.value = null;
	degradedFallbackUsed.value = false;

	const response = await client.listRecords(activeSlug.value);
	isLoading.value = false;

	if (response.degradedFallbackUsed === true) {
		degradedFallbackUsed.value = true;
	}

	if (!response.ok) {
		records.value = [];
		errorEnvelope.value = {
			status: response.status,
			errorCode: response.errorCode ?? `HTTP_${response.status}`,
			errorMessage: response.errorMessage ?? 'Failed to load control plane records.',
		};
		return;
	}

	records.value = response.data ?? [];
}

async function selectFeature(slug: Batch1FeatureSlug): Promise<void> {
	if (activeSlug.value === slug) {
		return;
	}
	closeSseDrawer();
	activeSlug.value = slug;
	successBanner.value = null;
	await loadRecords();
}

function regenerateIdempotencyKey(): void {
	idempotencyKeyInput.value = generateIdempotencyKey();
}

function parseCreatePayload(): CreateRecordInput | null {
	payloadParseError.value = null;
	try {
		const parsed: unknown = JSON.parse(createPayloadText.value);
		if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
			payloadParseError.value = 'JSON payload must be a JSON object.';
			return null;
		}
		return parsed as CreateRecordInput;
	} catch (error: unknown) {
		payloadParseError.value = error instanceof Error ? error.message : 'Invalid JSON payload.';
		return null;
	}
}

async function handleCreateRecord(): Promise<void> {
	const parsedBody = parseCreatePayload();
	if (!parsedBody) {
		return;
	}

	const trimmedKey = idempotencyKeyInput.value.trim();
	if (!trimmedKey) {
		payloadParseError.value = 'Idempotency-Key is required.';
		return;
	}

	syncClientAuth();
	isSubmitting.value = true;
	errorEnvelope.value = null;
	successBanner.value = null;

	const response = await client.createRecord(activeSlug.value, trimmedKey, parsedBody);
	isSubmitting.value = false;

	if (response.degradedFallbackUsed === true) {
		degradedFallbackUsed.value = true;
	}

	if (!response.ok) {
		errorEnvelope.value = {
			status: response.status,
			errorCode: response.errorCode ?? `HTTP_${response.status}`,
			errorMessage: response.errorMessage ?? 'Failed to create record.',
		};
		return;
	}

	const created = response.data;
	if (created) {
		records.value = [created, ...records.value.filter((item) => item.id !== created.id)];
		successBanner.value = `Created record ${created.id} (v${created.version}) with Idempotency-Key ${trimmedKey}.`;
	} else {
		successBanner.value = `Created record with Idempotency-Key ${trimmedKey}.`;
		await loadRecords();
	}

	idempotencyKeyInput.value = generateIdempotencyKey();
}

async function handleOptimisticUpdate(record: ControlPlaneRecord): Promise<void> {
	syncClientAuth();
	isSubmitting.value = true;
	errorEnvelope.value = null;
	successBanner.value = null;

	const updatedPayload: JsonObject = {
		...(record.payload ?? {}),
		lastUpdatedVia: 'ProdBatch1ControlPlaneView',
		previousVersion: record.version,
	};

	const response = await client.updateRecord(activeSlug.value, record.id, {
		version: record.version,
		name: record.name,
		status: record.status ?? 'active',
		payload: updatedPayload,
	});
	isSubmitting.value = false;

	if (response.degradedFallbackUsed === true) {
		degradedFallbackUsed.value = true;
	}

	if (!response.ok) {
		errorEnvelope.value = {
			status: response.status,
			errorCode: response.errorCode ?? `HTTP_${response.status}`,
			errorMessage: response.errorMessage ?? 'Failed to update record.',
		};
		return;
	}

	const updated = response.data;
	if (updated) {
		records.value = records.value.map((item) => (item.id === record.id ? updated : item));
		successBanner.value = `Updated record ${updated.id} to version v${updated.version}.`;
	} else {
		await loadRecords();
	}
}

async function handleDeleteRecord(record: ControlPlaneRecord): Promise<void> {
	syncClientAuth();
	isSubmitting.value = true;
	errorEnvelope.value = null;
	successBanner.value = null;

	const response = await client.deleteRecord(activeSlug.value, record.id);
	isSubmitting.value = false;

	if (response.degradedFallbackUsed === true) {
		degradedFallbackUsed.value = true;
	}

	if (!response.ok) {
		errorEnvelope.value = {
			status: response.status,
			errorCode: response.errorCode ?? `HTTP_${response.status}`,
			errorMessage: response.errorMessage ?? 'Failed to delete record.',
		};
		return;
	}

	records.value = records.value.filter((item) => item.id !== record.id);
	if (sseTargetRecord.value?.id === record.id) {
		closeSseDrawer();
	}
	successBanner.value = `Deleted record ${record.id}.`;
}

function disconnectSse(): void {
	if (activeEventSource) {
		activeEventSource.close();
		activeEventSource = null;
	}
	if (sseStatus.value !== 'idle') {
		sseStatus.value = 'closed';
	}
}

function openSseDrawer(record: ControlPlaneRecord): void {
	disconnectSse();
	sseTargetRecord.value = record;
	sseStreamUrl.value = client.getSseStreamUrl(activeSlug.value, record.id);
	sseEvents.value = [];
	sseStatus.value = 'idle';
	sseDrawerOpen.value = true;
}

function connectSse(): void {
	if (!sseStreamUrl.value || typeof globalThis.EventSource !== 'function') {
		sseStatus.value = 'error';
		return;
	}

	disconnectSse();
	sseStatus.value = 'connecting';

	const source = new globalThis.EventSource(sseStreamUrl.value);
	activeEventSource = source;

	source.onopen = () => {
		sseStatus.value = 'open';
	};

	source.onmessage = (event: MessageEvent<string>) => {
		sseSequence += 1;
		sseEvents.value = [
			{
				id: sseSequence,
				timestamp: new Date().toISOString(),
				payload: event.data,
			},
			...sseEvents.value.slice(0, 49),
		];
	};

	source.onerror = () => {
		sseStatus.value = 'error';
	};
}

function closeSseDrawer(): void {
	disconnectSse();
	sseDrawerOpen.value = false;
	sseTargetRecord.value = null;
	sseStreamUrl.value = '';
	sseStatus.value = 'idle';
}

function formatRecordSummary(record: ControlPlaneRecord): string {
	return JSON.stringify(record.payload ?? {});
}

onMounted(() => {
	void loadRecords();
});

onBeforeUnmount(() => {
	disconnectSse();
});
</script>

<template>
	<section class="batch1-control-plane" data-testid="prod-batch1-control-plane">
		<header class="control-plane-header">
			<div>
				<h1>Batch 1 Production Control Plane</h1>
				<RouterLink to="/prod-control-plane/approvals">Open human approval inbox (F03)</RouterLink>
				<RouterLink :to="{ name: 'Nrj8nFoundationUsage' }">Project usage ledger</RouterLink>
				<p class="subtitle">
					{{ activeFeature.code }} — {{ activeFeature.title }}
					<code class="endpoint-pill">{{ activeFeature.endpoint }}</code>
				</p>
			</div>
			<button
				type="button"
				class="btn btn-secondary"
				:disabled="isLoading"
				data-testid="refresh-records-btn"
				@click="loadRecords"
			>
				{{ isLoading ? 'Refreshing...' : 'Refresh' }}
			</button>
		</header>

		<nav class="feature-tabs" aria-label="Batch 1 Features" data-testid="feature-tabs">
			<button
				v-for="feature in BATCH1_FEATURES"
				:key="feature.slug"
				type="button"
				class="tab-btn"
				:class="{ active: activeSlug === feature.slug }"
				:data-testid="`feature-tab-${feature.slug}`"
				@click="selectFeature(feature.slug)"
			>
				<span class="tab-code">{{ feature.code }}</span>
				<span class="tab-title">{{ feature.title }}</span>
			</button>
		</nav>

		<section class="auth-panel" aria-label="Authentication" data-testid="auth-panel">
			<div class="auth-mode-toggle">
				<label>
					<input v-model="authMode" type="radio" value="apiKey" data-testid="auth-mode-apikey" />
					<span>X-N8N-API-KEY</span>
				</label>
				<label>
					<input v-model="authMode" type="radio" value="bearer" data-testid="auth-mode-bearer" />
					<span>Authorization: Bearer</span>
				</label>
			</div>

			<div class="auth-input-row">
				<input
					v-if="authMode === 'apiKey'"
					v-model="apiKeyInput"
					type="password"
					class="text-input"
					placeholder="Enter X-N8N-API-KEY credential"
					autocomplete="off"
					data-testid="auth-apikey-input"
				/>
				<input
					v-else
					v-model="bearerTokenInput"
					type="password"
					class="text-input"
					placeholder="Enter Bearer token"
					autocomplete="off"
					data-testid="auth-bearer-input"
				/>
				<button
					type="button"
					class="btn btn-primary"
					:disabled="isLoading"
					data-testid="apply-auth-btn"
					@click="loadRecords"
				>
					Apply &amp; Load
				</button>
			</div>
		</section>

		<div
			v-if="degradedFallbackUsed"
			class="banner banner-degraded"
			role="status"
			data-testid="state-degraded"
		>
			<strong>Degraded Fallback Active:</strong>
			The control plane responded using degraded fallback mode (<code
				>degradedFallbackUsed: true</code
			>). Some live durability or eventing guarantees may be reduced.
		</div>

		<div
			v-if="successBanner"
			class="banner banner-success"
			role="status"
			data-testid="operation-success-banner"
		>
			{{ successBanner }}
		</div>

		<div class="workspace-grid">
			<section class="card create-panel" aria-label="Create Record">
				<h2>Create {{ activeFeature.code }} Record</h2>
				<p class="panel-desc">{{ activeFeature.description }}</p>

				<form class="create-form" @submit.prevent="handleCreateRecord">
					<div class="field-group">
						<label for="idempotency-key-input">Idempotency-Key</label>
						<div class="inline-field">
							<input
								id="idempotency-key-input"
								v-model="idempotencyKeyInput"
								type="text"
								class="text-input"
								required
								data-testid="idempotency-key-input"
							/>
							<button
								type="button"
								class="btn btn-secondary"
								data-testid="regenerate-idempotency-btn"
								@click="regenerateIdempotencyKey"
							>
								New Key
							</button>
						</div>
					</div>

					<div class="field-group">
						<label for="create-payload-input">JSON Payload</label>
						<textarea
							id="create-payload-input"
							v-model="createPayloadText"
							rows="8"
							class="code-textarea"
							spellcheck="false"
							data-testid="create-payload-textarea"
						/>
						<p v-if="payloadParseError" class="field-error" data-testid="payload-parse-error">
							{{ payloadParseError }}
						</p>
					</div>

					<button
						type="submit"
						class="btn btn-primary"
						:disabled="isSubmitting"
						data-testid="create-record-btn"
					>
						{{ isSubmitting ? 'Submitting...' : 'Create Record' }}
					</button>
				</form>
			</section>

			<section class="card records-panel" aria-label="Records">
				<div class="records-header">
					<h2>Records ({{ records.length }})</h2>
				</div>

				<div
					v-if="uiState === 'loading'"
					class="state-box state-loading"
					role="status"
					data-testid="state-loading"
				>
					Loading {{ activeFeature.code }} records from <code>{{ activeFeature.endpoint }}</code
					>...
				</div>

				<div
					v-else-if="uiState === 'error' && errorEnvelope"
					class="state-box state-error"
					role="alert"
					data-testid="state-error"
				>
					<div class="error-header">
						<span class="error-badge">{{ formatErrorLabel(errorEnvelope.status) }}</span>
						<code class="error-code">{{ errorEnvelope.errorCode }}</code>
					</div>
					<p class="error-message">{{ errorEnvelope.errorMessage }}</p>
				</div>

				<div
					v-else-if="uiState === 'empty'"
					class="state-box state-empty"
					data-testid="state-empty"
				>
					No records exist yet for {{ activeFeature.code }}. Use the Create form to provision the
					first record.
				</div>

				<div v-else class="state-success" data-testid="state-success">
					<table class="records-table" data-testid="records-table">
						<thead>
							<tr>
								<th>ID</th>
								<th>Name</th>
								<th>Status</th>
								<th>Version</th>
								<th>Payload</th>
								<th>Actions</th>
							</tr>
						</thead>
						<tbody>
							<tr
								v-for="record in records"
								:key="record.id"
								:data-testid="`record-row-${record.id}`"
							>
								<td>
									<code>{{ record.id }}</code>
								</td>
								<td>{{ record.name ?? '—' }}</td>
								<td>{{ record.status ?? '—' }}</td>
								<td>
									<span class="version-pill">v{{ record.version }}</span>
								</td>
								<td class="payload-cell">
									<code>{{ formatRecordSummary(record) }}</code>
								</td>
								<td class="actions-cell">
									<button
										type="button"
										class="btn btn-small"
										:disabled="isSubmitting"
										:data-testid="`update-record-${record.id}`"
										@click="handleOptimisticUpdate(record)"
									>
										Update (v{{ record.version + 1 }})
									</button>
									<button
										type="button"
										class="btn btn-small btn-secondary"
										:data-testid="`sse-inspect-${record.id}`"
										@click="openSseDrawer(record)"
									>
										SSE Stream
									</button>
									<button
										type="button"
										class="btn btn-small btn-danger"
										:disabled="isSubmitting"
										:data-testid="`delete-record-${record.id}`"
										@click="handleDeleteRecord(record)"
									>
										Delete
									</button>
								</td>
							</tr>
						</tbody>
					</table>
				</div>
			</section>
		</div>

		<aside
			v-if="sseDrawerOpen && sseTargetRecord"
			class="sse-drawer"
			aria-label="SSE Stream Inspector"
			data-testid="sse-drawer"
		>
			<div class="sse-drawer-header">
				<div>
					<h3>SSE Stream Inspector</h3>
					<p class="subtitle">
						Record <code>{{ sseTargetRecord.id }}</code> ({{ activeFeature.code }})
					</p>
				</div>
				<button
					type="button"
					class="btn btn-small btn-secondary"
					data-testid="close-sse-drawer-btn"
					@click="closeSseDrawer"
				>
					Close
				</button>
			</div>

			<div class="sse-url-box">
				<span class="sse-label">Stream Endpoint</span>
				<code data-testid="sse-stream-url">{{ sseStreamUrl }}</code>
			</div>

			<div class="sse-controls">
				<span class="sse-status-pill" :data-status="sseStatus"> Status: {{ sseStatus }} </span>
				<button
					type="button"
					class="btn btn-small btn-primary"
					data-testid="connect-sse-btn"
					@click="connectSse"
				>
					Connect
				</button>
				<button
					type="button"
					class="btn btn-small btn-secondary"
					data-testid="disconnect-sse-btn"
					@click="disconnectSse"
				>
					Disconnect
				</button>
			</div>

			<div class="sse-log" data-testid="sse-events-log">
				<p v-if="sseEvents.length === 0" class="sse-empty">No SSE frames received yet.</p>
				<ul v-else>
					<li v-for="entry in sseEvents" :key="entry.id">
						<span class="sse-ts">{{ entry.timestamp }}</span>
						<code>{{ entry.payload }}</code>
					</li>
				</ul>
			</div>
		</aside>
	</section>
</template>

<style scoped>
.batch1-control-plane {
	display: flex;
	flex-direction: column;
	gap: 1rem;
	padding: 1.25rem;
	font-family:
		system-ui,
		-apple-system,
		sans-serif;
	color: #111827;
}

.control-plane-header {
	display: flex;
	justify-content: space-between;
	align-items: center;
	gap: 1rem;
}

.control-plane-header h1 {
	margin: 0;
	font-size: 1.35rem;
}

.subtitle {
	margin: 0.25rem 0 0;
	color: #4b5563;
	font-size: 0.875rem;
}

.endpoint-pill {
	margin-left: 0.5rem;
	padding: 0.125rem 0.4rem;
	border-radius: 4px;
	background: #f3f4f6;
	font-size: 0.8rem;
}

.feature-tabs {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
	gap: 0.5rem;
}

.tab-btn {
	display: flex;
	flex-direction: column;
	align-items: flex-start;
	gap: 0.15rem;
	padding: 0.6rem 0.75rem;
	border: 1px solid #d1d5db;
	border-radius: 6px;
	background: #fff;
	cursor: pointer;
	text-align: left;
}

.tab-btn.active {
	border-color: #2563eb;
	background: #eff6ff;
}

.tab-code {
	font-weight: 700;
	font-size: 0.75rem;
	color: #2563eb;
}

.tab-title {
	font-size: 0.825rem;
	color: #1f2937;
}

.auth-panel {
	display: flex;
	flex-wrap: wrap;
	justify-content: space-between;
	align-items: center;
	gap: 0.75rem;
	padding: 0.75rem 1rem;
	border: 1px solid #e5e7eb;
	border-radius: 6px;
	background: #f9fafb;
}

.auth-mode-toggle {
	display: flex;
	gap: 1rem;
	font-size: 0.875rem;
}

.auth-mode-toggle label {
	display: flex;
	align-items: center;
	gap: 0.35rem;
}

.auth-input-row {
	display: flex;
	flex: 1;
	min-width: 260px;
	gap: 0.5rem;
}

.banner {
	padding: 0.75rem 1rem;
	border-radius: 6px;
	font-size: 0.875rem;
}

.banner-degraded {
	background: #fffbeb;
	border: 1px solid #f59e0b;
	color: #92400e;
}

.banner-success {
	background: #ecfdf5;
	border: 1px solid #10b981;
	color: #065f46;
}

.workspace-grid {
	display: grid;
	grid-template-columns: minmax(280px, 360px) 1fr;
	gap: 1rem;
	align-items: start;
}

.card {
	border: 1px solid #e5e7eb;
	border-radius: 8px;
	background: #fff;
	padding: 1rem;
}

.card h2 {
	margin: 0 0 0.5rem;
	font-size: 1.05rem;
}

.panel-desc {
	margin: 0 0 0.75rem;
	font-size: 0.825rem;
	color: #4b5563;
}

.create-form {
	display: flex;
	flex-direction: column;
	gap: 0.75rem;
}

.field-group {
	display: flex;
	flex-direction: column;
	gap: 0.3rem;
}

.field-group label {
	font-size: 0.8rem;
	font-weight: 600;
}

.inline-field {
	display: flex;
	gap: 0.4rem;
}

.text-input,
.code-textarea {
	width: 100%;
	padding: 0.45rem 0.6rem;
	border: 1px solid #d1d5db;
	border-radius: 5px;
	font-size: 0.85rem;
	box-sizing: border-box;
}

.code-textarea {
	font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
	resize: vertical;
}

.field-error {
	margin: 0;
	color: #b91c1c;
	font-size: 0.8rem;
}

.state-box {
	padding: 1.25rem;
	border-radius: 6px;
	font-size: 0.875rem;
}

.state-loading {
	background: #f3f4f6;
	color: #374151;
}

.state-empty {
	background: #f9fafb;
	border: 1px dashed #d1d5db;
	color: #4b5563;
}

.state-error {
	background: #fef2f2;
	border: 1px solid #ef4444;
	color: #991b1b;
}

.error-header {
	display: flex;
	align-items: center;
	gap: 0.5rem;
	margin-bottom: 0.35rem;
}

.error-badge {
	padding: 0.15rem 0.5rem;
	border-radius: 4px;
	background: #dc2626;
	color: #fff;
	font-weight: 600;
	font-size: 0.75rem;
}

.error-code {
	font-size: 0.8rem;
}

.error-message {
	margin: 0;
}

.records-table {
	width: 100%;
	border-collapse: collapse;
	font-size: 0.85rem;
}

.records-table th,
.records-table td {
	padding: 0.55rem;
	border-bottom: 1px solid #e5e7eb;
	text-align: left;
	vertical-align: middle;
}

.version-pill {
	display: inline-block;
	padding: 0.1rem 0.4rem;
	border-radius: 999px;
	background: #e0e7ff;
	color: #3730a3;
	font-weight: 600;
	font-size: 0.75rem;
}

.payload-cell code {
	display: inline-block;
	max-width: 240px;
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
}

.actions-cell {
	display: flex;
	flex-wrap: wrap;
	gap: 0.35rem;
}

.btn {
	padding: 0.45rem 0.8rem;
	border: 1px solid transparent;
	border-radius: 5px;
	font-size: 0.825rem;
	font-weight: 600;
	cursor: pointer;
}

.btn:disabled {
	opacity: 0.6;
	cursor: not-allowed;
}

.btn-primary {
	background: #2563eb;
	color: #fff;
}

.btn-secondary {
	background: #f3f4f6;
	border-color: #d1d5db;
	color: #1f2937;
}

.btn-danger {
	background: #dc2626;
	color: #fff;
}

.btn-small {
	padding: 0.25rem 0.5rem;
	font-size: 0.75rem;
	background: #2563eb;
	color: #fff;
}

.btn-small.btn-secondary {
	background: #f3f4f6;
	color: #1f2937;
}

.btn-small.btn-danger {
	background: #dc2626;
	color: #fff;
}

.sse-drawer {
	border: 1px solid #cbd5e1;
	border-radius: 8px;
	background: #f8fafc;
	padding: 1rem;
	display: flex;
	flex-direction: column;
	gap: 0.75rem;
}

.sse-drawer-header {
	display: flex;
	justify-content: space-between;
	align-items: center;
}

.sse-drawer-header h3 {
	margin: 0;
	font-size: 1rem;
}

.sse-url-box {
	display: flex;
	flex-direction: column;
	gap: 0.2rem;
	padding: 0.5rem 0.75rem;
	background: #fff;
	border: 1px solid #e2e8f0;
	border-radius: 5px;
}

.sse-label {
	font-size: 0.7rem;
	text-transform: uppercase;
	color: #64748b;
	font-weight: 700;
}

.sse-controls {
	display: flex;
	align-items: center;
	gap: 0.5rem;
}

.sse-status-pill {
	padding: 0.2rem 0.5rem;
	border-radius: 4px;
	background: #e2e8f0;
	font-size: 0.75rem;
	font-weight: 600;
}

.sse-log {
	max-height: 220px;
	overflow-y: auto;
	background: #0f172a;
	color: #e2e8f0;
	border-radius: 6px;
	padding: 0.75rem;
	font-size: 0.8rem;
}

.sse-log ul {
	margin: 0;
	padding: 0;
	list-style: none;
	display: flex;
	flex-direction: column;
	gap: 0.4rem;
}

.sse-ts {
	color: #94a3b8;
	margin-right: 0.5rem;
}

.sse-empty {
	margin: 0;
	color: #94a3b8;
}
</style>
