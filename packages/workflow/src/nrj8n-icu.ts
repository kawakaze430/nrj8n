export type IcuNode =
	| ['text', string]
	| ['arg', string]
	| ['number' | 'date' | 'time', string]
	| ['hash']
	| ['select' | 'plural' | 'selectordinal', string, number, Array<[string, IcuNode[]]>];
const KEY = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
const bad = new Set(['__proto__', 'prototype', 'constructor']);
export const validIcuKey = (k: string) =>
	typeof k === 'string' &&
	KEY.test(k) &&
	k.split('.').every((part) => part !== '' && !bad.has(part));
const safeKey = validIcuKey;
const unsafe = (v: string) =>
	[...v].some((x) => {
		const c = x.charCodeAt(0);
		return (
			(c < 32 && ![9, 10, 13].includes(c)) ||
			c === 127 ||
			(c >= 0x202a && c <= 0x202e) ||
			(c >= 0x2066 && c <= 0x2069) ||
			x === '<' ||
			x === '>'
		);
	});
export function canonicalLocale(value: string) {
	if (
		typeof value !== 'string' ||
		value.length > 35 ||
		!/^[a-z]{2,3}(-[A-Z][a-z]{3})?(-[A-Z]{2}|-[0-9]{3})?$/.test(value)
	)
		throw Error('Invalid canonical BCP47 locale.');
	const locale = Intl.getCanonicalLocales(value)[0];
	if (
		locale !== value ||
		!Intl.PluralRules.supportedLocalesOf([locale]).length ||
		!Intl.DateTimeFormat.supportedLocalesOf([locale]).length
	)
		throw Error('Unsupported locale.');
	return locale;
}
export function resolveTextDirection(value: string): 'rtl' | 'ltr' {
	const locale = new Intl.Locale(canonicalLocale(value)),
		script = locale.maximize().script ?? '';
	return new Set([
		'Arab',
		'Hebr',
		'Thaa',
		'Nkoo',
		'Adlm',
		'Rohg',
		'Syrc',
		'Mand',
		'Samr',
		'Sogd',
		'Sogo',
	]).has(script)
		? 'rtl'
		: 'ltr';
}
class Parser {
	private at = 0;
	private nodes = 0;
	constructor(private readonly src: string) {
		if (typeof src !== 'string' || src.length < 1 || src.length > 1024 || unsafe(src))
			throw Error('Unsafe or oversized ICU message.');
	}
	private ws() {
		while (this.at < this.src.length && /\s/.test(this.src[this.at])) this.at++;
	}
	private expect(c: string) {
		this.ws();
		if (this.src[this.at] !== c) throw Error('Invalid ICU delimiter.');
		this.at++;
	}
	private token() {
		this.ws();
		const begin = this.at;
		while (this.at < this.src.length && /[A-Za-z0-9_.=-]/.test(this.src[this.at])) this.at++;
		if (begin === this.at) throw Error('Missing ICU token.');
		return this.src.slice(begin, this.at);
	}
	private node<T extends IcuNode>(n: T) {
		if (++this.nodes > 512) throw Error('ICU AST size exceeded.');
		return n;
	}
	private quoted() {
		this.at++;
		if (this.src[this.at] === "'") {
			this.at++;
			return "'";
		}
		if (!['{', '}', '#'].includes(this.src[this.at] ?? '')) return "'";
		let result = '';
		while (this.at < this.src.length) {
			const c = this.src[this.at++];
			if (c === "'") {
				if (this.src[this.at] === "'") {
					this.at++;
					result += "'";
					continue;
				}
				return result;
			}
			result += c;
		}
		throw Error('Unclosed ICU quote.');
	}
	private message(depth: number, inPlural: boolean, closing: boolean): IcuNode[] {
		if (depth > 12) throw Error('ICU depth limit.');
		const arr: IcuNode[] = [];
		let text = '';
		const flush = () => {
			if (text) {
				arr.push(this.node(['text', text]));
				text = '';
			}
		};
		while (this.at < this.src.length) {
			const c = this.src[this.at];
			if (c === '}') {
				if (!closing) throw Error('Unmatched ICU closing brace.');
				break;
			}
			if (c === "'") {
				text += this.quoted();
				continue;
			}
			if (c === '{') {
				flush();
				this.at++;
				arr.push(this.argument(depth + 1, inPlural));
				continue;
			}
			if (c === '#' && inPlural) {
				flush();
				this.at++;
				arr.push(this.node(['hash']));
				continue;
			}
			text += c;
			this.at++;
		}
		flush();
		if (closing) {
			if (this.at >= this.src.length) throw Error('Unclosed ICU option.');
			this.at++;
		}
		return arr;
	}
	private argument(depth: number, inPlural: boolean): IcuNode {
		const k = this.token();
		if (!safeKey(k)) throw Error('Invalid ICU argument.');
		this.ws();
		if (this.src[this.at] === '}') {
			this.at++;
			return this.node(['arg', k]);
		}
		this.expect(',');
		const kind = this.token();
		this.ws();
		if (['number', 'date', 'time'].includes(kind)) {
			this.expect('}');
			return this.node([kind as 'number' | 'date' | 'time', k]);
		}
		if (!['select', 'plural', 'selectordinal'].includes(kind))
			throw Error('Unsupported ICU argument type/style.');
		const choiceKind = kind as 'select' | 'plural' | 'selectordinal';
		this.expect(',');
		this.ws();
		let offset = 0;
		if (choiceKind !== 'select' && this.src.startsWith('offset:', this.at)) {
			this.at += 7;
			const raw = this.token();
			if (!/^\d{1,3}$/.test(raw)) throw Error('Invalid plural offset.');
			offset = Number(raw);
		}
		const options: Array<[string, IcuNode[]]> = [],
			seen = new Set<string>();
		while (true) {
			this.ws();
			if (this.src[this.at] === '}') {
				this.at++;
				break;
			}
			const option = this.token();
			if (
				seen.has(option) ||
				options.length >= 24 ||
				(choiceKind === 'select' && !safeKey(option)) ||
				(choiceKind !== 'select' && !/^(?:zero|one|two|few|many|other|=[0-9]{1,9})$/.test(option))
			)
				throw Error('Invalid ICU choice.');
			seen.add(option);
			this.expect('{');
			options.push([option, this.message(depth, choiceKind !== 'select' || inPlural, true)]);
		}
		if (!seen.has('other')) throw Error('ICU choice requires other.');
		return this.node([choiceKind, k, offset, options]);
	}
	parse() {
		const nodes = this.message(0, false, false);
		if (this.at !== this.src.length) throw Error('Trailing ICU input.');
		return nodes;
	}
}
export function parseIcuMessage(value: string) {
	return new Parser(value).parse();
}
export function messageSignature(nodes: readonly IcuNode[]) {
	const types = new Map<string, string>();
	const walk = (items: readonly IcuNode[]) => {
		for (const n of items) {
			if (n[0] === 'text' || n[0] === 'hash') continue;
			const type = ['arg', 'select'].includes(n[0])
				? 'text'
				: ['number', 'plural', 'selectordinal'].includes(n[0])
					? 'number'
					: 'date';
			const old = types.get(n[1]);
			if (old && old !== type) throw Error('ICU argument type conflict.');
			types.set(n[1], type);
			if (n[0] === 'select' || n[0] === 'plural' || n[0] === 'selectordinal')
				for (const [, child] of n[3]) walk(child);
		}
	};
	walk(nodes);
	return JSON.stringify(
		[...types.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
	);
}
export function renderIcuMessage(
	nodes: readonly IcuNode[],
	locale: string,
	values: Record<string, unknown>,
) {
	const lang = canonicalLocale(locale),
		number = new Intl.NumberFormat(lang),
		cardinal = new Intl.PluralRules(lang),
		ordinal = new Intl.PluralRules(lang, { type: 'ordinal' });
	let output = '';
	const append = (s: string) => {
		output += s;
		if (output.length > 16384) throw Error('ICU rendered length limit.');
	};
	const get = (k: string) => {
		if (!Object.hasOwn(values, k)) throw Error('Missing ICU argument.');
		return values[k];
	};
	const num = (v: unknown) => {
		if (typeof v !== 'number' || !Number.isFinite(v))
			throw Error('Expected finite numeric ICU argument.');
		return v;
	};
	const str = (v: unknown) => {
		if (typeof v !== 'string' || v.length > 4096 || unsafe(v)) throw Error('Unsafe text argument.');
		return v;
	};
	const walk = (items: readonly IcuNode[], plural?: number) => {
		for (const n of items) {
			switch (n[0]) {
				case 'text':
					append(n[1]);
					break;
				case 'hash':
					if (plural === undefined) throw Error('Hash outside plural.');
					append(number.format(plural));
					break;
				case 'arg':
					append(str(get(n[1])));
					break;
				case 'number':
					append(number.format(num(get(n[1]))));
					break;
				case 'date':
				case 'time': {
					const v = num(get(n[1])),
						d = new Date(v);
					if (!Number.isFinite(d.getTime())) throw Error('Invalid ICU date.');
					append(
						new Intl.DateTimeFormat(
							lang,
							n[0] === 'date'
								? { timeZone: 'UTC', dateStyle: 'medium' }
								: { timeZone: 'UTC', timeStyle: 'short' },
						).format(d),
					);
					break;
				}
				case 'select': {
					const v = str(get(n[1])),
						choice = n[3].find((x) => x[0] === v) ?? n[3].find((x) => x[0] === 'other');
					if (!choice) throw Error('Missing select fallback.');
					walk(choice[1], plural);
					break;
				}
				case 'plural':
				case 'selectordinal': {
					const v = num(get(n[1])),
						adjusted = v - n[2],
						category = (n[0] === 'plural' ? cardinal : ordinal).select(adjusted),
						choice =
							n[3].find((x) => x[0] === '=' + v) ??
							n[3].find((x) => x[0] === category) ??
							n[3].find((x) => x[0] === 'other');
					if (!choice) throw Error('Missing plural fallback.');
					walk(choice[1], adjusted);
					break;
				}
			}
		}
	};
	walk(nodes);
	return output;
}
export interface CompiledLocale {
	version: 1;
	locale: string;
	direction: 'rtl' | 'ltr';
	baseLocale: string;
	baseRevision: string;
	messages: Record<string, { effectiveLocale: string; ast: IcuNode[] }>;
}

function checkSimpleIcuNode(n: unknown[], kind: string, inPlural: boolean): boolean {
	if (kind === 'text') {
		if (n.length !== 2 || typeof n[1] !== 'string' || n[1].length > 1024 || unsafe(n[1]))
			throw Error('Unsafe compiled ICU text.');
		return true;
	}
	if (kind === 'hash') {
		if (n.length !== 1 || !inPlural) throw Error('Invalid compiled plural hash.');
		return true;
	}
	if (['arg', 'number', 'date', 'time'].includes(kind)) {
		if (n.length !== 2 || typeof n[1] !== 'string' || !safeKey(n[1]))
			throw Error('Invalid compiled ICU argument.');
		return true;
	}
	return false;
}
function checkIcuOptions(
	options: unknown[],
	kind: string,
	depth: number,
	inPlural: boolean,
	count: { value: number },
) {
	const seen = new Set<string>();
	for (const opt of options) {
		if (
			!Array.isArray(opt) ||
			opt.length !== 2 ||
			typeof opt[0] !== 'string' ||
			seen.has(opt[0]) ||
			(kind === 'select'
				? !safeKey(opt[0])
				: !/^(?:zero|one|two|few|many|other|=[0-9]{1,9})$/.test(opt[0]))
		)
			throw Error('Invalid compiled ICU option.');
		seen.add(opt[0]);
		checkIcuAst(opt[1], depth + 1, inPlural || kind !== 'select', count);
	}
	if (!seen.has('other')) throw Error('Missing compiled ICU fallback.');
}
function checkIcuChoice(
	n: unknown[],
	kind: string,
	depth: number,
	inPlural: boolean,
	count: { value: number },
) {
	if (
		!['select', 'plural', 'selectordinal'].includes(kind) ||
		n.length !== 4 ||
		typeof n[1] !== 'string' ||
		!safeKey(n[1]) ||
		typeof n[2] !== 'number' ||
		!Number.isSafeInteger(n[2]) ||
		n[2] < 0 ||
		n[2] > 999 ||
		(kind === 'select' && n[2] !== 0) ||
		!Array.isArray(n[3]) ||
		n[3].length > 24
	)
		throw Error('Invalid compiled ICU choice.');
	checkIcuOptions(n[3], kind, depth, inPlural, count);
}
function checkIcuAst(
	raw: unknown,
	depth = 0,
	inPlural = false,
	count = { value: 0 },
): asserts raw is IcuNode[] {
	if (!Array.isArray(raw) || depth > 12 || raw.length > 512)
		throw Error('Invalid compiled ICU AST.');
	for (const n of raw) {
		if (++count.value > 512 || !Array.isArray(n) || typeof n[0] !== 'string')
			throw Error('Invalid compiled ICU node.');
		if (!checkSimpleIcuNode(n, n[0], inPlural)) checkIcuChoice(n, n[0], depth, inPlural, count);
	}
}
export function validateCompiledLocale(raw: unknown): CompiledLocale {
	if (
		!raw ||
		typeof raw !== 'object' ||
		Array.isArray(raw) ||
		Object.keys(raw).sort().join(',') !==
			'baseLocale,baseRevision,direction,locale,messages,version'
	)
		throw Error('Invalid compiled locale schema.');
	const b = raw as CompiledLocale;
	if (
		b.version !== 1 ||
		canonicalLocale(b.locale) !== b.locale ||
		canonicalLocale(b.baseLocale) !== b.baseLocale ||
		b.direction !== resolveTextDirection(b.locale) ||
		!/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(b.baseRevision) ||
		!b.messages ||
		typeof b.messages !== 'object' ||
		Array.isArray(b.messages)
	)
		throw Error('Invalid compiled locale scope.');
	const entries = Object.entries(b.messages);
	if (!entries.length || entries.length > 512)
		throw Error('Invalid compiled locale message count.');
	for (const [k, v] of entries) {
		if (
			!safeKey(k) ||
			!v ||
			Object.keys(v).sort().join(',') !== 'ast,effectiveLocale' ||
			![b.locale, b.baseLocale].includes(v.effectiveLocale)
		)
			throw Error('Invalid compiled locale message.');
		checkIcuAst(v.ast);
		messageSignature(v.ast);
	}
	return b;
}
export function renderCompiledLocale(
	bundle: CompiledLocale,
	key: string,
	values: Record<string, unknown>,
) {
	if (!safeKey(key) || !Object.hasOwn(bundle.messages, key))
		throw Error('Unknown localized message key.');
	const item = bundle.messages[key];
	return {
		text: renderIcuMessage(item.ast, item.effectiveLocale, values),
		locale: item.effectiveLocale,
		direction: resolveTextDirection(item.effectiveLocale),
	};
}
