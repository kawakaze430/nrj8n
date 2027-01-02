import { createHash } from 'node:crypto';

export type Scalar = string | number | boolean | null;
export interface CompilerTrace {
	runId: string;
	input: Record<string, unknown>;
	expected: Scalar;
	baselineCostMicros: number;
}
export type RuleArtifact =
	| { kind: 'jsonata'; path: string[]; expression: string }
	| { kind: 'regex'; path: string[]; left: string; right: string; expression: string };
export interface RuleContract {
	paths: string[][];
	delimiters: string[];
}
const segment = (s: string) =>
	/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(s) && !['constructor', 'prototype', '__proto__'].includes(s);
const safePath = (p: string[]) => p.length >= 1 && p.length <= 4 && p.every(segment);
function read(input: Record<string, unknown>, path: string[]): unknown {
	if (!safePath(path)) return undefined;
	let v: unknown = input;
	for (const key of path) {
		if (!v || typeof v !== 'object' || Array.isArray(v) || !Object.hasOwn(v, key)) return undefined;
		const descriptor = Object.getOwnPropertyDescriptor(v, key);
		if (!descriptor || !('value' in descriptor)) return undefined;
		v = descriptor.value;
	}
	return v;
}
function scalar(v: unknown): v is Scalar {
	return (
		v === null ||
		typeof v === 'boolean' ||
		(typeof v === 'number' && Number.isFinite(v)) ||
		(typeof v === 'string' && v.length <= 4096)
	);
}
const safeDelimiter = (d: string) =>
	d.length >= 1 &&
	d.length <= 64 &&
	Array.from(d).every((c) => /^[A-Za-z0-9]$/.test(c) || ' _:=;,.|<>[]{}()/+-'.includes(c));
function escapeRegex(s: string) {
	return Array.from(s, (c) => ('\\^$.*+?()[]{}|'.includes(c) ? '\\' + c : c)).join('');
}
function regexExpression(l: string, r: string) {
	return escapeRegex(l) + '([\\s\\S]+?)' + escapeRegex(r);
}
export function evaluateCompiledRule(
	rule: RuleArtifact,
	input: Record<string, unknown>,
): { matched: true; value: Scalar } | { matched: false } {
	if (!safePath(rule.path)) return { matched: false };
	const value = read(input, rule.path);
	if (rule.kind === 'jsonata')
		return rule.expression === rule.path.join('.') && scalar(value)
			? { matched: true, value }
			: { matched: false };
	if (
		rule.kind !== 'regex' ||
		!safeDelimiter(rule.left) ||
		!safeDelimiter(rule.right) ||
		rule.left === rule.right ||
		rule.expression !== regexExpression(rule.left, rule.right) ||
		typeof value !== 'string' ||
		value.length > 16384
	)
		return { matched: false };
	// Literal delimiter scanning, not arbitrary user regex evaluation. Linear,
	// bounded input, no catastrophic backtracking or execution of expressions.
	const a = value.indexOf(rule.left);
	if (a < 0 || value.indexOf(rule.left, a + rule.left.length) >= 0) return { matched: false };
	const start = a + rule.left.length,
		b = value.indexOf(rule.right, start);
	if (b <= start || value.indexOf(rule.right, b + rule.right.length) >= 0)
		return { matched: false };
	const result = value.slice(start, b);
	return scalar(result) ? { matched: true, value: result } : { matched: false };
}
function equal(rule: RuleArtifact, t: CompilerTrace) {
	const result = evaluateCompiledRule(rule, t.input);
	return result.matched && Object.is(result.value, t.expected);
}
export function synthesizeDeterministicRule(
	training: readonly CompilerTrace[],
	contract: RuleContract,
	strategy: 'auto' | 'jsonata' | 'regex',
): RuleArtifact | null {
	if (
		training.length < 20 ||
		training.length > 200 ||
		new Set(training.map((t) => t.runId)).size !== training.length ||
		contract.paths.length > 32 ||
		contract.delimiters.length > 16 ||
		!contract.paths.every(safePath) ||
		!contract.delimiters.every(safeDelimiter)
	)
		throw new Error('Invalid compiler training contract.');
	const paths = [...contract.paths].sort(
		(a, b) =>
			a.length - b.length || (a.join('.') < b.join('.') ? -1 : a.join('.') > b.join('.') ? 1 : 0),
	);
	if (strategy !== 'regex')
		for (const path of paths) {
			const rule: RuleArtifact = { kind: 'jsonata', path: [...path], expression: path.join('.') };
			if (training.every((t) => equal(rule, t))) return rule;
		}
	if (strategy !== 'jsonata')
		for (const path of paths)
			for (const left of contract.delimiters)
				for (const right of contract.delimiters) {
					if (left === right) continue;
					const rule: RuleArtifact = {
						kind: 'regex',
						path: [...path],
						left,
						right,
						expression: regexExpression(left, right),
					};
					if (training.every((t) => equal(rule, t))) return rule;
				}
	return null;
}
export interface CompilerRates {
	fixedCostMicros: number;
	runtimeCostMicrosPerSecond: number;
	rateRevision: string;
}
export function verifyCompilerHoldout(
	rule: RuleArtifact,
	trainingIds: ReadonlySet<string>,
	holdout: readonly CompilerTrace[],
	rates: CompilerRates,
) {
	if (
		holdout.length !== 500 ||
		new Set(holdout.map((t) => t.runId)).size !== 500 ||
		holdout.some((t) => trainingIds.has(t.runId)) ||
		!Number.isSafeInteger(rates.fixedCostMicros) ||
		rates.fixedCostMicros < 0 ||
		rates.fixedCostMicros > 1000000000 ||
		!Number.isSafeInteger(rates.runtimeCostMicrosPerSecond) ||
		rates.runtimeCostMicrosPerSecond < 0 ||
		rates.runtimeCostMicrosPerSecond > 1000000000
	)
		throw new Error('Independent 500-run holdout and valid accounting rates required.');
	let matches = 0,
		abstentions = 0,
		baseline = 0,
		compiled = 0,
		totalElapsedUs = 0;
	const evidence = createHash('sha256');
	for (const t of holdout) {
		if (
			!scalar(t.expected) ||
			!Number.isSafeInteger(t.baselineCostMicros) ||
			t.baselineCostMicros < 0 ||
			t.baselineCostMicros > 1000000000
		)
			throw Error('Invalid measured baseline trace.');
		const start = performance.now(),
			result = evaluateCompiledRule(rule, t.input),
			elapsedUs = Math.ceil((performance.now() - start) * 1000);
		const match = result.matched && Object.is(result.value, t.expected);
		if (match) matches++;
		if (!result.matched) abstentions++;
		// Abstention retains original LLM cost. Deterministic runtime charge
		// uses measured elapsed time under the authoritative R07 price schedule.
		if (!Number.isSafeInteger(elapsedUs) || elapsedUs < 0 || elapsedUs > 60000000)
			throw Error('Runtime accounting observation out of bounds.');
		const runtimeCharge =
			rates.fixedCostMicros + Math.ceil((elapsedUs * rates.runtimeCostMicrosPerSecond) / 1000000);
		if (!Number.isSafeInteger(runtimeCharge) || runtimeCharge > 1000000000)
			throw Error('Runtime charge out of bounds.');
		const cost = runtimeCharge + (result.matched ? 0 : t.baselineCostMicros);
		baseline += t.baselineCostMicros;
		compiled += cost;
		totalElapsedUs += elapsedUs;
		evidence.update(JSON.stringify([t.runId, match, result.matched, t.baselineCostMicros, cost]));
	}
	const parityBps = matches * 20,
		costReductionBps = baseline > 0 ? Math.floor(((baseline - compiled) * 10000) / baseline) : null;
	return {
		sampleCount: 500,
		matches,
		abstentions,
		parityBps,
		baselineCostMicros: baseline,
		compiledCostMicros: compiled,
		costReductionBps,
		totalElapsedUs,
		rateRevision: rates.rateRevision,
		evidenceDigest: evidence.digest('hex'),
		eligible: parityBps >= 9900 && costReductionBps !== null && costReductionBps >= 7000,
	};
}
