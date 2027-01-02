import { createHash } from 'node:crypto';

export const ERP_SYSTEMS = [
	'netsuite',
	'xero',
	'quickbooks',
	'stripe',
	'r20_invoice_ninja',
] as const;
export type ErpSystem = (typeof ERP_SYSTEMS)[number];
export type JournalDirection = 'inbound' | 'outbound' | 'bidirectional';
export interface JournalLine {
	accountCode: string;
	debit: string;
	credit: string;
}
export interface NormalizedJournalLine {
	accountCode: string;
	debitMinor: string;
	creditMinor: string;
}
export interface JournalEvidence {
	currency: string;
	minorScale: number;
	lines: NormalizedJournalLine[];
	totalMinor: string;
	digest: string;
}
export interface LedgerOrigin {
	system: ErpSystem;
	connectionRef: string;
	documentId: string;
}
export interface LedgerLocation {
	system: ErpSystem;
	connectionRef: string;
	ledgerRef: string;
}
export interface JournalReceipt {
	operationId: string;
	originKey: string;
	target: LedgerLocation;
	journalId: string;
	receiptId: string;
	currency: string;
	minorScale: number;
	lines: JournalLine[];
	status: 'posted';
}
const identifier = (value: unknown, max = 128): value is string =>
	typeof value === 'string' && value.length <= max && /^[A-Za-z0-9_.:/-]+$/.test(value);
const system = (value: unknown): value is ErpSystem =>
	typeof value === 'string' && (ERP_SYSTEMS as readonly string[]).includes(value);
const hex = (value: unknown): value is string =>
	typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const hash = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const scaleValid = (scale: number) => Number.isSafeInteger(scale) && scale >= 0 && scale <= 3;
const MAX_MINOR = 9_000_000_000_000_000_000n;
const textMinor = /^(0|[1-9]\d{0,18})$/;
/** Exact decimal to integer conversion; reject floats, signs, exponent notation,
 * grouping symbols, overprecision and non-canonical leading zeroes. */
export function parseDecimalMinor(value: unknown, scale: number): bigint {
	if (
		!scaleValid(scale) ||
		typeof value !== 'string' ||
		value.length > 24 ||
		!/^(0|[1-9]\d{0,18})(?:\.\d{1,3})?$/.test(value)
	)
		throw new Error('Invalid exact decimal amount.');
	const [whole, fraction = ''] = value.split('.');
	if (fraction.length > scale) throw new Error('Amount exceeds currency minor-unit precision.');
	const result = BigInt(whole) * 10n ** BigInt(scale) + BigInt(fraction.padEnd(scale, '0') || '0');
	if (result > MAX_MINOR) throw new Error('Amount exceeds supported journal bound.');
	return result;
}
export function formatDecimalMinor(value: string, scale: number) {
	if (!scaleValid(scale) || !textMinor.test(value) || BigInt(value) > MAX_MINOR)
		throw new Error('Invalid minor-unit amount.');
	if (scale === 0) return value;
	const padded = value.padStart(scale + 1, '0');
	return padded.slice(0, -scale) + '.' + padded.slice(-scale);
}
function checkedLocation(value: LedgerLocation) {
	if (
		!value ||
		!system(value.system) ||
		!identifier(value.connectionRef) ||
		!identifier(value.ledgerRef)
	)
		throw new Error('Untrusted ledger location.');
	return [value.system, value.connectionRef, value.ledgerRef] as const;
}
export function canonicalOriginKey(tenantId: string, origin: LedgerOrigin) {
	if (
		!identifier(tenantId) ||
		!origin ||
		!system(origin.system) ||
		!identifier(origin.connectionRef) ||
		!identifier(origin.documentId)
	)
		throw new Error('Invalid verified journal origin.');
	return hash(['f74-origin-v1', tenantId, origin.system, origin.connectionRef, origin.documentId]);
}
export function canonicalJournalOperation(
	tenantId: string,
	origin: LedgerOrigin,
	target: LedgerLocation,
) {
	return hash(['f74-post-v1', canonicalOriginKey(tenantId, origin), ...checkedLocation(target)]);
}
export function isOriginDestination(origin: LedgerOrigin, target: LedgerLocation) {
	return origin.system === target.system && origin.connectionRef === target.connectionRef;
}
/** Per-journal balance is isolated to one verified currency and minor scale.
 * Group by account then sort deterministically, tolerating harmless rearrangement
 * and repeated account lines but never a debit/credit netting or FX offset. */
export function normalizeJournal(
	currency: string,
	minorScale: number,
	lines: readonly JournalLine[],
): JournalEvidence {
	if (
		typeof currency !== 'string' ||
		!/^[A-Z]{3}$/.test(currency) ||
		!scaleValid(minorScale) ||
		!Array.isArray(lines) ||
		lines.length < 2 ||
		lines.length > 100
	)
		throw new Error('Invalid journal shape.');
	const grouped = new Map<string, { debit: bigint; credit: bigint }>();
	let debitTotal = 0n,
		creditTotal = 0n;
	for (const line of lines) {
		if (
			!line ||
			!identifier(line.accountCode, 64) ||
			Object.keys(line).sort().join(',') !== 'accountCode,credit,debit'
		)
			throw new Error('Invalid journal account line.');
		const debit = parseDecimalMinor(line.debit, minorScale),
			credit = parseDecimalMinor(line.credit, minorScale);
		if ((debit === 0n) === (credit === 0n))
			throw new Error('Each line must have exactly one nonzero side.');
		const totals = grouped.get(line.accountCode) ?? { debit: 0n, credit: 0n };
		totals.debit += debit;
		totals.credit += credit;
		grouped.set(line.accountCode, totals);
		debitTotal += debit;
		creditTotal += credit;
		if (debitTotal > MAX_MINOR || creditTotal > MAX_MINOR)
			throw new Error('Journal total exceeds supported bound.');
	}
	if (debitTotal === 0n || debitTotal !== creditTotal || grouped.size < 2)
		throw new Error('Unbalanced or empty double-entry journal.');
	// Keep both sides individually; never net opposing debit and credit amounts.
	const normalized = [...grouped.entries()]
		.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
		.map(([accountCode, t]) => ({
			accountCode,
			debitMinor: t.debit.toString(),
			creditMinor: t.credit.toString(),
		}));
	const totalMinor = debitTotal.toString();
	return {
		currency,
		minorScale,
		lines: normalized,
		totalMinor,
		digest: hash(['f74-journal-v1', currency, minorScale, normalized, totalMinor]),
	};
}
export function convertJournalLines(evidence: JournalEvidence): JournalLine[] {
	const lines: JournalLine[] = [];
	for (const line of evidence.lines) {
		if (line.debitMinor !== '0')
			lines.push({
				accountCode: line.accountCode,
				debit: formatDecimalMinor(line.debitMinor, evidence.minorScale),
				credit: formatDecimalMinor('0', evidence.minorScale),
			});
		if (line.creditMinor !== '0')
			lines.push({
				accountCode: line.accountCode,
				debit: formatDecimalMinor('0', evidence.minorScale),
				credit: formatDecimalMinor(line.creditMinor, evidence.minorScale),
			});
	}
	return lines;
}
export function verifyJournalReceipt(
	expected: {
		operationId: string;
		originKey: string;
		target: LedgerLocation;
		evidence: JournalEvidence;
	},
	receipt: JournalReceipt,
) {
	if (
		!receipt ||
		!hex(expected.operationId) ||
		!hex(expected.originKey) ||
		receipt.operationId !== expected.operationId ||
		receipt.originKey !== expected.originKey ||
		JSON.stringify(checkedLocation(receipt.target)) !==
			JSON.stringify(checkedLocation(expected.target)) ||
		!identifier(receipt.journalId) ||
		!identifier(receipt.receiptId) ||
		receipt.status !== 'posted'
	)
		throw new Error('Journal receipt identity or posting state differs.');
	const actual = normalizeJournal(receipt.currency, receipt.minorScale, receipt.lines);
	if (
		actual.digest !== expected.evidence.digest ||
		actual.totalMinor !== expected.evidence.totalMinor
	)
		throw new Error('Target journal does not reconcile exactly.');
	return {
		journalId: receipt.journalId,
		receiptId: receipt.receiptId,
		digest: actual.digest,
		totalMinor: actual.totalMinor,
		currency: actual.currency,
		minorScale: actual.minorScale,
	};
}
