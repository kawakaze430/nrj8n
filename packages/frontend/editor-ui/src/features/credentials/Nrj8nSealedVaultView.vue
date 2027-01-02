<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import {
	generateRecoverableVaultKey,
	openVaultSecret,
	parseVaultRecoveryPackage,
	recoverVaultKey,
	sealVaultSecret,
	type SealedVaultCiphertext,
	type VaultRecoveryPackage,
} from './zk-vault-crypto';
import { SealedVaultClient, type VaultMetadata, type VaultRecord } from './zk-vault-api';

const client = new SealedVaultClient(),
	project = ref(''),
	vault = ref(''),
	secret = ref(''),
	passphrase = ref(''),
	shown = ref(''),
	message = ref(''),
	error = ref(''),
	busy = ref(false);
const current = shallowRef<VaultRecord | null>(null),
	key = shallowRef<CryptoKey | null>(null),
	recovery = shallowRef<VaultRecoveryPackage | null>(null),
	confirmed = ref(false),
	downloaded = ref(false),
	confirmRevoke = ref(false);
type Prepared = {
	key: CryptoKey;
	recovery: VaultRecoveryPackage;
	mode: 'create' | 'rotate';
	version: number;
};
const prepared = shallowRef<Prepared | null>(null);
type Mutation = {
	type: 'create' | 'update' | 'revoke';
	idempotency: string;
	version: number;
	sealed?: SealedVaultCiphertext;
	key?: CryptoKey;
};
const mutation = shallowRef<Mutation | null>(null);
let generation = 0,
	controller: AbortController | undefined,
	hideTimer: ReturnType<typeof setTimeout> | undefined;
const unlocked = computed(() => key.value !== null);
const scope = () => ({ tenantId: project.value, vaultId: vault.value });
function hide() {
	shown.value = '';
	if (hideTimer !== undefined) clearTimeout(hideTimer);
	hideTimer = undefined;
}
function lock() {
	generation++;
	controller?.abort();
	controller = undefined;
	busy.value = false;
	key.value = null;
	prepared.value = null;
	mutation.value = null;
	recovery.value = null;
	current.value = null;
	secret.value = '';
	passphrase.value = '';
	confirmed.value = false;
	downloaded.value = false;
	confirmRevoke.value = false;
	hide();
	message.value = '';
	error.value = '';
}
watch([project, vault], lock, { flush: 'sync' });
onBeforeUnmount(lock);
function alive(g: number) {
	if (g !== generation) throw new Error('Vault context changed.');
}
async function run(work: (g: number, signal: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	busy.value = true;
	error.value = '';
	message.value = '';
	controller = new AbortController();
	const g = generation;
	try {
		await work(g, controller.signal);
	} catch (e) {
		if (g === generation) error.value = e instanceof Error ? e.message : 'Vault operation failed.';
	} finally {
		if (g === generation) {
			busy.value = false;
			controller = undefined;
			passphrase.value = '';
			secret.value = '';
		}
	}
}
function newId() {
	vault.value = crypto.randomUUID();
}
async function load() {
	await run(async (g, signal) => {
		if (mutation.value || prepared.value)
			throw new Error('Discard or finish the pending mutation first.');
		const data = await client.read(project.value, vault.value, signal);
		alive(g);
		current.value = data;
		key.value = null;
		recovery.value = null;
		hide();
		message.value = 'Ciphertext loaded. Import your recovery file to unlock.';
	});
}
async function chooseRecovery(event: Event) {
	const input = event.target as HTMLInputElement,
		file = input.files?.[0];
	input.value = '';
	if (!file) return;
	await run(async (g) => {
		if (file.size > 4096) throw new Error('Recovery file is too large.');
		const parsed = parseVaultRecoveryPackage(JSON.parse(await file.text()));
		alive(g);
		if (
			parsed.tenantId !== project.value ||
			parsed.vaultId !== vault.value ||
			(current.value && parsed.keyVersion !== current.value.keyVersion)
		)
			throw new Error('Recovery file belongs to another vault or key generation.');
		recovery.value = parsed;
		message.value = 'Recovery file loaded locally; enter its passphrase.';
	});
}
async function unlock() {
	await run(async (g) => {
		if (!current.value || !recovery.value)
			throw new Error('Load the ciphertext and recovery file first.');
		const row = current.value,
			local = await recoverVaultKey(
				{ ...scope(), keyVersion: row.keyVersion },
				recovery.value,
				passphrase.value,
			);
		// Authenticate the current ciphertext before accepting an unlocked key.
		await openVaultSecret(
			local,
			{ ...scope(), version: row.version, keyVersion: row.keyVersion },
			row,
		);
		alive(g);
		key.value = local;
		recovery.value = null;
		message.value = 'Vault unlocked in this browser session.';
	});
}
async function show() {
	await run(async (g) => {
		if (!key.value || !current.value) throw new Error('Unlock the vault first.');
		const row = current.value,
			clear = await openVaultSecret(
				key.value,
				{ ...scope(), version: row.version, keyVersion: row.keyVersion },
				row,
			);
		alive(g);
		hide();
		shown.value = clear;
		hideTimer = setTimeout(hide, 30000);
	});
}
async function prepare(mode: 'create' | 'rotate') {
	await run(async (g) => {
		if (mutation.value || prepared.value)
			throw new Error('Finish or discard the previous mutation.');
		if (mode === 'create' && current.value) throw new Error('Create requires a new vault ID.');
		if (mode === 'rotate' && (!current.value || !key.value))
			throw new Error('Unlock the vault before rotation.');
		const version = mode === 'create' ? 1 : current.value!.version + 1,
			keyVersion = mode === 'create' ? 1 : current.value!.keyVersion + 1;
		const result = await generateRecoverableVaultKey({ ...scope(), keyVersion }, passphrase.value);
		alive(g);
		prepared.value = { ...result, mode, version };
		downloaded.value = false;
		confirmed.value = false;
		hide();
		message.value = 'Key prepared locally. Download and save its recovery file before sealing.';
	});
}
function download() {
	if (!prepared.value) return;
	const blob = new Blob([JSON.stringify(prepared.value.recovery)], { type: 'application/json' }),
		url = URL.createObjectURL(blob),
		a = document.createElement('a');
	try {
		a.href = url;
		a.download =
			'nrj8n-vault-' + vault.value + '-key-' + prepared.value.recovery.keyVersion + '.json';
		a.click();
		downloaded.value = true;
	} finally {
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	}
}
async function transmit(g: number, signal: AbortSignal) {
	const m = mutation.value;
	if (!m) throw new Error('No pending request.');
	const id = vault.value,
		p = project.value;
	let meta: VaultMetadata;
	if (m.type === 'revoke') meta = await client.revoke(p, id, m.version, m.idempotency, signal);
	else if (m.type === 'create' && m.sealed)
		meta = await client.create(p, id, m.sealed, m.idempotency, signal);
	else if (m.sealed) meta = await client.update(p, id, m.version, m.sealed, m.idempotency, signal);
	else throw new Error('Invalid pending mutation.');
	alive(g);
	if (m.type === 'revoke') {
		if (meta.status !== 'revoked' || meta.version !== m.version + 1)
			throw new Error('Unexpected revoke receipt.');
		key.value = null;
		current.value = null;
		prepared.value = null;
		recovery.value = null;
		hide();
		message.value = 'Vault revoked. Previously downloaded copies cannot be erased remotely.';
	} else {
		if (
			!m.sealed ||
			meta.status !== 'sealed' ||
			meta.version !== (m.type === 'create' ? 1 : m.version + 1) ||
			meta.keyVersion !== m.sealed.keyVersion
		)
			throw new Error('Unexpected mutation receipt; reload before writing.');
		const bytes = Uint8Array.from(m.sealed.ciphertextHex.match(/../g) ?? [], (v) =>
			Number.parseInt(v, 16),
		);
		const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (v) =>
			v.toString(16).padStart(2, '0'),
		).join('');
		alive(g);
		if (digest !== meta.ciphertextSha256)
			throw new Error('Ciphertext receipt integrity mismatch; reload before writing.');
		current.value = {
			...meta,
			status: 'sealed',
			nonceHex: m.sealed.nonceHex,
			ciphertextHex: m.sealed.ciphertextHex,
		};
		key.value = m.key ?? null;
		prepared.value = null;
		recovery.value = null;
		message.value = 'Sealed ciphertext saved.';
	}
	mutation.value = null;
	confirmed.value = false;
	downloaded.value = false;
	confirmRevoke.value = false;
}
async function sealPrepared() {
	await run(async (g, signal) => {
		const p = prepared.value;
		if (!p || !downloaded.value || !confirmed.value)
			throw new Error('Save the recovery file and its separate passphrase first.');
		const sealed = await sealVaultSecret(
			p.key,
			{ ...scope(), version: p.version, keyVersion: p.recovery.keyVersion },
			secret.value,
		);
		alive(g);
		mutation.value = {
			type: p.mode === 'create' ? 'create' : 'update',
			idempotency: crypto.randomUUID(),
			version: p.version - 1,
			sealed,
			key: p.key,
		};
		await transmit(g, signal);
	});
}
async function write() {
	await run(async (g, signal) => {
		if (!current.value || !key.value || mutation.value || prepared.value)
			throw new Error('Unlock the vault and finish pending operations first.');
		const local = key.value,
			row = current.value,
			sealed = await sealVaultSecret(
				local,
				{ ...scope(), version: row.version + 1, keyVersion: row.keyVersion },
				secret.value,
			);
		alive(g);
		mutation.value = {
			type: 'update',
			idempotency: crypto.randomUUID(),
			version: row.version,
			sealed,
			key: local,
		};
		await transmit(g, signal);
	});
}
async function revoke() {
	await run(async (g, signal) => {
		if (!current.value || !confirmRevoke.value || mutation.value || prepared.value)
			throw new Error('Explicitly confirm revocation first.');
		mutation.value = {
			type: 'revoke',
			version: current.value.version,
			idempotency: crypto.randomUUID(),
		};
		await transmit(g, signal);
	});
}
async function retry() {
	await run(transmit);
}
function discard() {
	lock();
	message.value = 'Pending local state discarded. Reload the vault before another mutation.';
}
</script>

<template>
	<section class="sealed-vault" data-test-id="nrj8n-sealed-vault">
		<h1>Zero-knowledge sensitive vault</h1>
		<p>
			Only sealed ciphertext leaves this browser. Save your encrypted recovery file and separate
			high-entropy passphrase. The server cannot restore your key.
		</p>
		<label>Project ID <input v-model="project" :disabled="busy" autocomplete="off" /></label>
		<label>Vault ID <input v-model="vault" :disabled="busy" autocomplete="off" /></label>
		<div class="row">
			<button :disabled="busy" @click="newId">New vault ID</button
			><button :disabled="busy || !!mutation || !!prepared" @click="load">Load ciphertext</button
			><button @click="discard">Lock / discard local state</button>
		</div>
		<p v-if="current">
			Revision {{ current.version }} · key generation {{ current.keyVersion }} ·
			{{ unlocked ? 'Unlocked locally' : 'Locked' }}
		</p>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<label
			>Recovery passphrase
			<input v-model="passphrase" type="password" autocomplete="off" :disabled="busy"
		/></label>
		<div class="row">
			<button :disabled="busy || !!current || !!mutation || !!prepared" @click="prepare('create')">
				Prepare new vault key</button
			><button :disabled="busy || !unlocked || !!mutation || !!prepared" @click="prepare('rotate')">
				Prepare key rotation
			</button>
		</div>
		<label
			>Import recovery file (local only)
			<input
				type="file"
				accept="application/json,.json"
				:disabled="busy || !current || !!mutation || !!prepared"
				@change="chooseRecovery"
		/></label>
		<button :disabled="busy || !recovery || !current" @click="unlock">Unlock locally</button>
		<div v-if="prepared">
			<button :disabled="busy" @click="download">Download encrypted recovery file</button
			><label
				><input v-model="confirmed" type="checkbox" :disabled="!downloaded || busy" /> I saved the
				file and know its separate passphrase.</label
			>
		</div>
		<label
			>New secret
			<input v-model="secret" type="password" autocomplete="off" :disabled="busy || !!mutation"
		/></label>
		<div class="row">
			<button :disabled="busy || !prepared || !confirmed || !!mutation" @click="sealPrepared">
				Seal and save prepared key</button
			><button :disabled="busy || !unlocked || !!prepared || !!mutation" @click="write">
				Seal new revision
			</button>
		</div>
		<div class="row">
			<button :disabled="busy || !unlocked" @click="show">
				Show decrypted value for 30 seconds</button
			><button @click="hide">Hide</button>
		</div>
		<pre v-if="shown" aria-label="Decrypted value">{{ shown }}</pre>
		<label
			><input
				v-model="confirmRevoke"
				type="checkbox"
				:disabled="busy || !current || !!mutation || !!prepared"
			/>
			Permanently revoke the current server ciphertext. Copies already downloaded cannot be
			erased.</label
		>
		<button
			:disabled="busy || !confirmRevoke || !current || !!mutation || !!prepared"
			@click="revoke"
		>
			Revoke vault
		</button>
		<button v-if="mutation" :disabled="busy" @click="retry">
			Retry exact pending ciphertext / revoke request
		</button>
	</section>
</template>

<style scoped>
.sealed-vault {
	max-width: 780px;
	margin: 24px auto;
	padding: 24px;
	display: grid;
	gap: 12px;
}
label {
	display: grid;
	gap: 4px;
}
input:not([type='checkbox']) {
	padding: 8px;
	max-width: 100%;
	border: 1px solid var(--color-foreground-base);
	border-radius: 4px;
}
.row {
	display: flex;
	flex-wrap: wrap;
	gap: 8px;
}
button {
	padding: 8px 12px;
	border: 1px solid var(--color-foreground-base);
	border-radius: 4px;
}
pre {
	white-space: pre-wrap;
	overflow-wrap: anywhere;
	border: 1px solid var(--color-foreground-base);
	padding: 12px;
}
</style>
