import { createHash, createPublicKey, verify } from 'node:crypto';
import { StripeBillingError, type SqlQueryExecutor, type StripeUsageFact } from 'n8n-core';
import { z } from 'zod';

const Ref = z.string().regex(/^[a-zA-Z0-9_.:/-]{1,128}$/);
const Source = z.enum(['execution-engine', 'r38-ai', 'connector', 'storage']);
const Unit = z.enum(['exec', 'tokens', 'api_call', 'bytes']);
const SafeAttribute = z.union([z.string().max(128), z.number().finite(), z.boolean()]);
// Wire ordering exactly matches F11 usageSigningBytes and normalizeUsage on PR #15.
const Evidence = z
	.object({
		tenantId: Ref,
		source: Source,
		eventId: Ref,
		workflowId: Ref,
		executionId: Ref,
		traceId: z
			.string()
			.regex(/^[a-f0-9]{32}$/)
			.refine((v) => !/^[0]+$/.test(v)),
		spanId: z
			.string()
			.regex(/^[a-f0-9]{16}$/)
			.refine((v) => !/^[0]+$/.test(v)),
		spanName: Ref,
		severity: z.enum(['info', 'warn', 'error', 'critical']),
		unitKind: Unit,
		units: z.number().int().min(1).max(1000000000000),
		billable: z.literal(true),
		startedAtMs: z.number().int().positive(),
		endedAtMs: z.number().int().positive(),
		errorCode: z
			.string()
			.regex(/^[A-Z0-9_.-]{1,64}$/)
			.nullable(),
		attributes: z.record(z.string(), SafeAttribute),
	})
	.strict();
export const F11SignerSchema = z
	.object({ tenantId: Ref, source: Source, keyId: Ref, publicKeyPem: z.string().min(32).max(512) })
	.strict();
export type F11Signer = z.infer<typeof F11SignerSchema>;
type UsageRow = Record<string, unknown> & {
	payload_json: unknown;
	event_digest: string;
	signer_key_id: string;
	signature_hex: string;
};
const units: Record<z.infer<typeof Source>, z.infer<typeof Unit>> = {
	'execution-engine': 'exec',
	'r38-ai': 'tokens',
	connector: 'api_call',
	storage: 'bytes',
};
const spans: Record<z.infer<typeof Source>, readonly string[]> = {
	'execution-engine': ['workflow.execute', 'workflow.node', 'workflow.retry'],
	'r38-ai': ['llm.invoke', 'llm.tokens', 'llm.guardrail'],
	connector: ['connector.call', 'connector.retry'],
	storage: ['storage.read', 'storage.write'],
};
const denied = () =>
	new StripeBillingError(
		'Measured usage evidence unavailable or invalid.',
		403,
		'BILLING_USAGE_DENIED',
	);
const table = (db: SqlQueryExecutor) => {
	const prefix = db.tablePrefix ?? '';
	if (prefix.includes('\0') || Buffer.byteLength(prefix + 'nrj8n_telemetry_metering_f11') > 63)
		throw denied();
	return '"' + (prefix + 'nrj8n_telemetry_metering_f11').replace(/"/g, '""') + '"';
};
function attributes(raw: Record<string, string | number | boolean>) {
	const entries = Object.entries(raw).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
	if (entries.length > 12) throw denied();
	for (const [key, v] of entries) {
		let valid = false;
		if (key === 'attempt')
			valid = typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= 1000;
		else if (key === 'queueWaitMs')
			valid = typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= 86400000;
		else if (key === 'httpStatus')
			valid = typeof v === 'number' && Number.isSafeInteger(v) && v >= 100 && v <= 599;
		else if (key === 'cacheHit' || key === 'retry') valid = typeof v === 'boolean';
		else if (key === 'cachedTokens')
			valid = typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= 1000000000;
		else if (key === 'modelRevisionDigest')
			valid = typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
		else if (key === 'connector')
			valid =
				typeof v === 'string' &&
				['stripe', 'salesforce', 'gmail', 'openai', 'custom', 'internal'].includes(v);
		if (!valid) throw denied();
	}
	return Object.fromEntries(entries);
}
export function verifyF11BillingRow(
	row: UsageRow,
	tenantId: string,
	source: unknown,
	eventId: string,
	signers: readonly F11Signer[],
	now = Date.now(),
) {
	const e = Evidence.parse(row.payload_json);
	if (
		e.tenantId !== tenantId ||
		e.source !== source ||
		e.eventId !== eventId ||
		e.unitKind !== units[e.source] ||
		!spans[e.source].includes(e.spanName) ||
		e.endedAtMs > now ||
		e.endedAtMs < e.startedAtMs ||
		e.endedAtMs - e.startedAtMs > 30 * 86400000 ||
		(['error', 'critical'].includes(e.severity) && e.errorCode === null) ||
		!/^[a-f0-9]{128}$/.test(row.signature_hex) ||
		!/^[a-f0-9]{64}$/.test(row.event_digest)
	)
		throw denied();
	e.attributes = attributes(e.attributes);
	if (
		typeof e.attributes.cachedTokens === 'number' &&
		(e.unitKind !== 'tokens' || e.attributes.cachedTokens > e.units)
	)
		throw denied();
	// Zod output follows the exact F11 normalized field order; explicitly reconstruct for stable wire hashing.
	const normalized = {
		tenantId: e.tenantId,
		source: e.source,
		eventId: e.eventId,
		workflowId: e.workflowId,
		executionId: e.executionId,
		traceId: e.traceId,
		spanId: e.spanId,
		spanName: e.spanName,
		severity: e.severity,
		unitKind: e.unitKind,
		units: e.units,
		billable: e.billable,
		startedAtMs: e.startedAtMs,
		endedAtMs: e.endedAtMs,
		errorCode: e.errorCode,
		attributes: e.attributes,
	};
	const bytes = Buffer.from(JSON.stringify(['nrj8n-f11-usage-v1', normalized])),
		digest = createHash('sha256').update(bytes).digest('hex');
	const trusted = signers.find(
		(s) => s.tenantId === tenantId && s.source === source && s.keyId === row.signer_key_id,
	);
	if (!trusted || digest !== row.event_digest) throw denied();
	const key = createPublicKey(trusted.publicKeyPem);
	if (
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, bytes, key, Buffer.from(row.signature_hex, 'hex'))
	)
		throw denied();
	return {
		tenantId,
		source: e.source,
		eventId: e.eventId,
		eventDigest: digest,
		unitKind: e.unitKind,
		units: e.units,
		billable: true as const,
		occurredAtSeconds: Math.floor(e.endedAtMs / 1000),
	};
}
/** Reads only canonical F11 persisted evidence. Before F11 is deployed, billing
 * cannot invent usage and the missing table is a fail-closed dependency. */
export async function readF11BillingFact(
	db: SqlQueryExecutor,
	tenantId: string,
	source: string,
	eventId: string,
	signers: readonly F11Signer[],
	subscription: (fact: Omit<StripeUsageFact, 'subscriptionId'>) => string,
): Promise<StripeUsageFact> {
	Source.parse(source);
	Ref.parse(eventId);
	Ref.parse(tenantId);
	const row = (
		await db.query<UsageRow>(
			`SELECT payload_json,event_digest,signer_key_id,signature_hex FROM ${table(db)} WHERE tenant_id=$1 AND source=$2 AND event_id=$3`,
			[tenantId, source, eventId],
		)
	).rows[0];
	if (!row) throw denied();
	const fact = verifyF11BillingRow(row, tenantId, source, eventId, signers);
	return { ...fact, subscriptionId: subscription(fact) };
}
