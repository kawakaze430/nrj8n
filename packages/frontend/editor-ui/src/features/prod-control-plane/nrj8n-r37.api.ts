type Obj = Record<string, unknown>;
const object = (v: unknown): Obj => {
	if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('Invalid R37 response.');
	return v as Obj;
};
const id = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(v) && v !== '.' && v !== '..';
export type GrantStatus = 'active' | 'paused' | 'revoked';
export type Grant = {
	id: string;
	status: GrantStatus;
	version: number;
	dashboardName: string;
	datasetId: string;
	allowedOrigins: string[];
	widgetSlugs: string[];
	embedTtlSeconds: number;
	refreshCron: string;
	embedAvailable: boolean;
};
export type GrantInput = {
	dashboardName: string;
	datasetId: string;
	allowedOrigins: string[];
	widgetSlugs: string[];
	embedTtlSeconds: number;
	refreshCron: string;
};
export type Token = { token: string; expiresAt: string; origin: string; widgetSlugs: string[] };
export type Series = { kind: 'series'; points: Array<{ label: string; value: number }> };
export function httpsOrigin(value: string) {
	const u = new URL(value);
	if (
		u.protocol !== 'https:' ||
		u.username ||
		u.password ||
		u.pathname !== '/' ||
		u.search ||
		u.hash
	)
		throw new Error('Enter an exact HTTPS origin.');
	return u.origin;
}
function strings(value: unknown, max: number, validate: (item: string) => boolean) {
	if (
		!Array.isArray(value) ||
		value.length < 1 ||
		value.length > max ||
		value.some((v) => typeof v !== 'string' || !validate(v))
	)
		throw new Error('Invalid R37 scope.');
	return value as string[];
}
const slug = (v: string) => /^[A-Za-z0-9_.-]{1,128}$/.test(v);
const originValid = (v: string) => {
	try {
		return httpsOrigin(v) === v;
	} catch {
		return false;
	}
};
function grant(value: unknown): Grant {
	const g = object(value);
	if (
		!id(g.id) ||
		!['active', 'paused', 'revoked'].includes(String(g.status)) ||
		!Number.isSafeInteger(g.version) ||
		Number(g.version) < 1 ||
		typeof g.dashboardName !== 'string' ||
		typeof g.datasetId !== 'string' ||
		typeof g.refreshCron !== 'string' ||
		typeof g.embedAvailable !== 'boolean' ||
		!Number.isInteger(g.embedTtlSeconds) ||
		Number(g.embedTtlSeconds) < 60 ||
		Number(g.embedTtlSeconds) > 900
	)
		throw new Error('Invalid R37 grant.');
	return {
		id: g.id,
		status: g.status as GrantStatus,
		version: Number(g.version),
		dashboardName: g.dashboardName,
		datasetId: g.datasetId,
		allowedOrigins: strings(g.allowedOrigins, 10, originValid),
		widgetSlugs: strings(g.widgetSlugs, 25, slug),
		embedTtlSeconds: Number(g.embedTtlSeconds),
		refreshCron: g.refreshCron,
		embedAvailable: g.embedAvailable,
	};
}
export function parseSeries(value: unknown): Series {
	const s = object(value);
	if (s.kind !== 'series' || !Array.isArray(s.points) || s.points.length > 250)
		throw new Error('Invalid R37 widget data.');
	return {
		kind: 'series',
		points: s.points.map((raw) => {
			const p = object(raw);
			if (
				typeof p.label !== 'string' ||
				p.label.length > 128 ||
				typeof p.value !== 'number' ||
				!Number.isFinite(p.value)
			)
				throw new Error('Invalid R37 series point.');
			return { label: p.label, value: p.value };
		}),
	};
}
export class NativeR37Client {
	constructor(
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private path(project: string, grantId?: string) {
		if (!ref(project) || (grantId !== undefined && !id(grantId)))
			throw new Error('Invalid R37 project or grant.');
		return (
			'/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards/' +
			encodeURIComponent(project) +
			(grantId ? '/' + grantId : '')
		);
	}
	private async request(
		path: string,
		method: 'GET' | 'POST' | 'PATCH',
		signal: AbortSignal,
		body?: Obj,
		key?: string,
		token?: string,
	) {
		const response = await this.transport(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: {
				accept: 'application/json',
				...(body ? { 'content-type': 'application/json' } : {}),
				...(key ? { 'idempotency-key': key } : {}),
				...(token ? { 'x-nrj8n-embed-token': token } : {}),
			},
			...(body ? { body: JSON.stringify(body) } : {}),
			signal,
		});
		if (!response.ok) throw new Error('R37 request failed (HTTP ' + response.status + ').');
		const raw = await response.text();
		if (raw.length > 262144) throw new Error('R37 response exceeds limit.');
		return object(object(JSON.parse(raw)).data);
	}
	async list(project: string, signal: AbortSignal) {
		const d = await this.request(this.path(project), 'GET', signal);
		if (!Array.isArray(d.entries) || d.entries.length > 50) throw new Error('Invalid grant list.');
		return d.entries.map(grant);
	}
	async create(project: string, input: GrantInput, key: string, signal: AbortSignal) {
		const d = await this.request(
			this.path(project),
			'POST',
			signal,
			{ ...input, allowedOrigins: input.allowedOrigins.map(httpsOrigin) },
			key,
		);
		if (!id(d.grantId) || !['active', 'paused'].includes(String(d.status)))
			throw new Error('Invalid grant creation receipt.');
		return d.grantId;
	}
	async change(
		project: string,
		g: Grant,
		status: GrantStatus,
		rotateToken: boolean,
		key: string,
		signal: AbortSignal,
	) {
		const d = await this.request(
			this.path(project, g.id),
			'PATCH',
			signal,
			{ version: g.version, status, rotateToken },
			key,
		);
		if (d.grantId !== g.id || d.status !== status || d.version !== g.version + 1)
			throw new Error('Invalid grant update receipt.');
		return d;
	}
	async token(project: string, g: Grant, origin: string, signal: AbortSignal): Promise<Token> {
		const expected = httpsOrigin(origin);
		if (!g.allowedOrigins.includes(expected) || g.status !== 'active')
			throw new Error('Origin or active grant unavailable.');
		const d = await this.request(this.path(project, g.id) + '/token', 'POST', signal, {
			origin: expected,
		});
		if (
			typeof d.token !== 'string' ||
			d.token.length > 8192 ||
			d.token.split('.').length !== 3 ||
			d.origin !== expected ||
			typeof d.expiresAt !== 'string' ||
			!Number.isFinite(Date.parse(d.expiresAt)) ||
			Date.parse(d.expiresAt) <= Date.now() ||
			Date.parse(d.expiresAt) > Date.now() + 905000
		)
			throw new Error('Invalid R37 token receipt.');
		const widgetSlugs = strings(d.widgetSlugs, 25, slug);
		if (widgetSlugs.some((w) => !g.widgetSlugs.includes(w)))
			throw new Error('Invalid R37 widget scope.');
		return { token: d.token, expiresAt: d.expiresAt, origin: expected, widgetSlugs };
	}
	async widget(project: string, g: Grant, token: Token, widget: string, signal: AbortSignal) {
		if (
			Date.parse(token.expiresAt) <= Date.now() ||
			!token.widgetSlugs.includes(widget) ||
			!g.widgetSlugs.includes(widget)
		)
			throw new Error('Embed grant expired or widget not allowed.');
		const d = await this.request(
			this.path(project, g.id) + '/widget',
			'POST',
			signal,
			{ origin: token.origin, widget },
			undefined,
			token.token,
		);
		if (
			d.grantId !== g.id ||
			d.widget !== widget ||
			typeof d.gatewayLatencyMs !== 'number' ||
			!Number.isFinite(d.gatewayLatencyMs) ||
			d.gatewayLatencyMs < 0 ||
			d.renderP95Ms !== null
		)
			throw new Error('Invalid R37 widget receipt.');
		return { series: parseSeries(d.series), gatewayLatencyMs: d.gatewayLatencyMs };
	}
}
