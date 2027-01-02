<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import {
	NativeBillingClient,
	type BillingPlan,
	type MeterView,
	type SubscriptionEvidence,
} from './nrj8n-billing.api';
const client = new NativeBillingClient(),
	project = ref(''),
	plans = shallowRef<BillingPlan[]>([]),
	selected = ref(-1),
	eventId = ref(''),
	meterId = ref(''),
	meter = shallowRef<MeterView | null>(null),
	invoices = shallowRef<SubscriptionEvidence | null>(null),
	portalUrl = ref(''),
	confirmed = ref(false),
	error = ref(''),
	message = ref(''),
	busy = ref(false);
const plan = computed(() => plans.value[selected.value]),
	pending = shallowRef<{ plan: BillingPlan; eventId: string; key: string } | null>(null);
let generation = 0,
	controller: AbortController | undefined;
function clearSelection() {
	generation++;
	controller?.abort();
	controller = undefined;
	busy.value = false;
	portalUrl.value = '';
	invoices.value = null;
	meter.value = null;
	pending.value = null;
	eventId.value = '';
	meterId.value = '';
	confirmed.value = false;
	message.value = '';
	error.value = '';
}
function reset() {
	clearSelection();
	plans.value = [];
	selected.value = -1;
}
watch(project, reset, { flush: 'sync' });
watch(selected, clearSelection, { flush: 'sync' });
onBeforeUnmount(reset);
function alive(g: number) {
	if (g !== generation) throw new Error('Billing scope changed.');
}
async function run(work: (g: number, signal: AbortSignal) => Promise<void>) {
	if (busy.value) return;
	busy.value = true;
	error.value = '';
	message.value = '';
	const g = generation;
	controller = new AbortController();
	try {
		await work(g, controller.signal);
	} catch (e) {
		if (g === generation)
			error.value = e instanceof Error ? e.message : 'Billing operation failed.';
	} finally {
		if (g === generation) {
			busy.value = false;
			controller = undefined;
		}
	}
}
async function load() {
	await run(async (g, signal) => {
		const result = await client.plans(project.value, signal);
		alive(g);
		plans.value = result;
		selected.value = -1;
		message.value = 'Approved billing plans loaded.';
	});
}
async function evidence() {
	await run(async (g, signal) => {
		if (!plan.value) throw new Error('Select a billing plan.');
		const result = await client.evidence(project.value, plan.value, signal);
		alive(g);
		invoices.value = result;
	});
}
async function portal() {
	await run(async (g, signal) => {
		if (!plan.value) throw new Error('Select a billing plan.');
		portalUrl.value = '';
		const url = await client.portal(project.value, plan.value, crypto.randomUUID(), signal);
		alive(g);
		portalUrl.value = url;
		message.value = 'Stripe portal is ready. Open it to manage billing yourself.';
	});
}
async function submit(g: number, signal: AbortSignal) {
	const req = pending.value;
	if (!req) throw new Error('No pending usage reference.');
	const result = await client.meter(project.value, req.plan, req.eventId, req.key, signal);
	alive(g);
	meter.value = result;
	meterId.value = result.id;
	pending.value = null;
	confirmed.value = false;
	message.value = 'Measured usage queued. This is not a payment confirmation.';
}
async function queue() {
	await run(async (g, signal) => {
		if (!plan.value || !confirmed.value || pending.value)
			throw new Error('Confirm the verified usage reference.');
		pending.value = { plan: plan.value, eventId: eventId.value, key: crypto.randomUUID() };
		await submit(g, signal);
	});
}
async function retry() {
	await run(submit);
}
async function status() {
	await run(async (g, signal) => {
		const result = await client.readMeter(project.value, meterId.value, signal);
		alive(g);
		meter.value = result;
	});
}
</script>
<template>
	<section class="billing" data-test-id="nrj8n-native-billing">
		<h1>Usage metering &amp; billing</h1>
		<p>
			Only signed measured usage can be queued. Meter acceptance and local amount previews are not
			charges or paid invoices.
		</p>
		<label>Project ID <input v-model="project" :disabled="busy" autocomplete="off" /></label>
		<button :disabled="busy || !!pending" @click="load">Load approved plans</button>
		<p v-if="error" role="alert">{{ error }}</p>
		<p v-if="message" role="status">{{ message }}</p>
		<label
			>Billing binding
			<select v-model.number="selected" :disabled="busy || !!pending">
				<option :value="-1">Select a plan</option>
				<option
					v-for="(p, i) in plans"
					:key="p.subscriptionId + ':' + p.source + ':' + i"
					:value="i"
				>
					{{ p.subscriptionId }} · {{ p.source }} · {{ p.livemode ? 'LIVE' : 'TEST' }}
				</option>
			</select></label
		>
		<div v-if="plan" class="panel">
			<p>
				{{ plan.unitPriceMinor }} {{ plan.currency.toUpperCase() }} minor units per
				{{ plan.unitKind }} · pricing {{ plan.pricingVersion }}
			</p>
			<label
				>Canonical F11 usage event ID
				<input v-model="eventId" :disabled="busy || !!pending" autocomplete="off"
			/></label>
			<label
				><input v-model="confirmed" type="checkbox" :disabled="busy || !!pending" /> Queue this
				authoritative measured event for the selected
				{{ plan.livemode ? 'LIVE' : 'TEST' }} subscription. No client-entered price or
				quantity.</label
			>
			<button :disabled="busy || !confirmed || !eventId || !!pending" @click="queue">
				Queue verified usage
			</button>
			<button v-if="pending" :disabled="busy" @click="retry">Retry exact event reference</button>
			<button :disabled="busy" @click="evidence">Load signed invoice evidence</button>
			<button :disabled="busy || !plan.portalAvailable" @click="portal">
				Prepare Stripe customer portal
			</button>
			<a v-if="portalUrl" :href="portalUrl" target="_blank" rel="noopener noreferrer"
				>Open secure Stripe billing portal</a
			>
		</div>
		<label
			>Meter receipt identifier
			<input v-model="meterId" :disabled="busy || !!pending" autocomplete="off"
		/></label>
		<button :disabled="busy || !meterId || !!pending" @click="status">Check meter status</button>
		<div v-if="meter" class="panel">
			<p>Local preview: {{ meter.previewAmountMinor }} minor units</p>
			<p>
				Recorded status: {{ meter.status }} ·
				{{ meter.submissionState ?? 'awaiting provider evidence' }}
			</p>
		</div>
		<div v-if="invoices" class="panel">
			<h2>Signed invoice evidence</h2>
			<p>
				{{ invoices.evidence }}
				<span v-if="invoices.truncated">(bounded history; requires review)</span>
			</p>
			<p>This is evidence, not an automatic entitlement grant.</p>
			<ul>
				<li v-for="i in invoices.invoices" :key="i.invoiceId">
					{{ i.invoiceId }} · {{ i.state }} · paid {{ i.amountPaidMinor }} / due
					{{ i.amountDueMinor }} {{ i.currency.toUpperCase() }} minor units
					<strong v-if="i.reviewRequired">Review required</strong>
				</li>
			</ul>
		</div>
	</section>
</template>
<style scoped>
.billing {
	max-width: 800px;
	margin: 24px auto;
	padding: 24px;
	display: grid;
	gap: 12px;
}
.panel,
label {
	display: grid;
	gap: 8px;
}
input:not([type='checkbox']),
select,
button {
	padding: 8px;
	border: 1px solid var(--color-foreground-base);
	border-radius: 4px;
}
</style>
