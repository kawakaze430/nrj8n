import { FrozenSdkError } from './r03-f16-frozen-sdk';

type Dict = Record<string, unknown>;
const unsupported = (detail: string) => {
	throw new FrozenSdkError(422, 'SDK_GENERATION_UNSUPPORTED', detail);
};
const object = (v: unknown): Dict =>
	v && typeof v === 'object' && !Array.isArray(v)
		? (v as Dict)
		: unsupported('Expected object schema.');
const keys = (v: Dict) => Object.keys(v).sort();
const str = (v: unknown) => (typeof v === 'string' ? v : unsupported('Expected schema string.'));
const q = (v: string) => JSON.stringify(v);
const primitive = (v: unknown): string => {
	if (
		v === null ||
		typeof v === 'string' ||
		typeof v === 'boolean' ||
		(typeof v === 'number' && Number.isFinite(v))
	)
		return JSON.stringify(v);
	return unsupported('Unsupported enum value.');
};
const methods = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as const;

type Render = (raw: unknown, depth?: number) => string;
type Method = (typeof methods)[number];
type OperationDef = {
	path: string;
	method: string;
	params: string[];
	query: string[];
	body: boolean;
	jsonStatuses: string[];
	successStatuses: string[];
};

function renderReference(s: Dict, schemas: Dict) {
	const reference = str(s.$ref),
		prefix = '#/components/schemas/';
	if (!reference.startsWith(prefix))
		return unsupported('Only local component schema references supported.');
	const name = reference.slice(prefix.length).replace(/~1/g, '/').replace(/~0/g, '~');
	if (!Object.hasOwn(schemas, name)) return unsupported('Unresolved component schema.');
	if (keys(s).some((k) => !['$ref', 'description', 'title'].includes(k)))
		return unsupported('Reference sibling constraints require full compiler.');
	return 'SchemaTypes[' + q(name) + ']';
}

function renderObject(s: Dict, render: Render, depth: number) {
	const props = s.properties === undefined ? {} : object(s.properties),
		required = s.required === undefined ? [] : s.required;
	if (
		!Array.isArray(required) ||
		required.some((k) => typeof k !== 'string' || !Object.hasOwn(props, k))
	)
		return unsupported('Invalid required property.');
	if (
		s.additionalProperties !== undefined &&
		s.additionalProperties !== false &&
		keys(props).length > 0
	)
		return unsupported('Mixed additional properties need full compiler.');
	const fields = keys(props).map(
		(k) => q(k) + (required.includes(k) ? '' : '?') + ': ' + render(props[k], depth + 1) + ';',
	);
	if (keys(props).length === 0 && s.additionalProperties !== false)
		return (
			'Record<string, ' +
			(s.additionalProperties === true || s.additionalProperties === undefined
				? 'unknown'
				: render(s.additionalProperties, depth + 1)) +
			'>'
		);
	if (s.additionalProperties !== false) fields.push('[key: string]: unknown;');
	return '{ ' + fields.join(' ') + ' }';
}

function renderType(s: Dict, render: Render, depth: number): string {
	switch (s.type) {
		case 'string':
			return 'string';
		case 'integer':
		case 'number':
			return 'number';
		case 'boolean':
			return 'boolean';
		case 'null':
			return 'null';
		case 'array':
			return 'ReadonlyArray<' + render(s.items, depth + 1) + '>';
		case 'object':
			return renderObject(s, render, depth);
		default:
			return unsupported('Schema must declare a supported type or local reference.');
	}
}

function schemaRenderer(schemas: Dict): Render {
	let nodes = 0;
	const render: Render = (raw, depth = 0) => {
		if (++nodes > 20000 || depth > 30)
			return unsupported('Schema complexity exceeds generator bounds.');
		const s = object(raw);
		if (s.$ref !== undefined) return renderReference(s, schemas);
		if (
			[
				'allOf',
				'oneOf',
				'anyOf',
				'not',
				'if',
				'then',
				'else',
				'patternProperties',
				'dependentSchemas',
				'unevaluatedProperties',
				'prefixItems',
				'contains',
			].some((k) => Object.hasOwn(s, k))
		)
			return unsupported('Complex JSON Schema composition requires full compiler.');
		if (Object.hasOwn(s, 'const')) return primitive(s.const);
		if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum.map(primitive).join(' | ');
		if (Array.isArray(s.type)) {
			if (s.type.length !== 2 || !s.type.includes('null'))
				return unsupported('Only nullable type unions supported.');
			const t = s.type.find((x) => x !== 'null');
			return '(' + render({ ...s, type: t }, depth + 1) + ') | null';
		}
		return renderType(s, render, depth);
	};
	return render;
}

function operationParameters(op: Dict, path: string, render: Render) {
	const params = op.parameters === undefined ? [] : op.parameters;
	if (!Array.isArray(params) || params.length > 100) unsupported('Invalid parameter list.');
	const pathFields: string[] = [],
		queryFields: string[] = [],
		paramNames: string[] = [],
		queryNames: string[] = [];
	for (const raw of params as unknown[]) {
		const param = object(raw),
			pn = str(param.name),
			where = param.in;
		if (
			!/^[A-Za-z_][A-Za-z0-9_.-]{0,100}$/.test(pn) ||
			param.$ref !== undefined ||
			param.style !== undefined ||
			param.explode !== undefined
		)
			unsupported('Unsupported parameter serialization.');
		const schema = object(param.schema);
		if (!['string', 'integer', 'number', 'boolean'].includes(String(schema.type)))
			unsupported('Only primitive path and query parameters supported.');
		if (where === 'path') {
			if (param.required !== true || !path.includes('{' + pn + '}') || paramNames.includes(pn))
				unsupported('Invalid path parameter.');
			paramNames.push(pn);
			pathFields.push(q(pn) + ': ' + render(schema) + ';');
		} else if (where === 'query') {
			if (queryNames.includes(pn)) unsupported('Duplicate query parameter.');
			queryNames.push(pn);
			queryFields.push(q(pn) + (param.required === true ? '' : '?') + ': ' + render(schema) + ';');
		} else unsupported('Header/cookie parameters require explicit compiler support.');
	}
	const placeholders = Array.from(path.matchAll(/\{([^}]+)\}/g), (m) => m[1]);
	if (placeholders.some((n) => !paramNames.includes(n)))
		unsupported('Missing path parameter declaration.');
	const fields: string[] = [];
	if (pathFields.length) fields.push('path: { ' + pathFields.join(' ') + ' };');
	if (queryFields.length)
		fields.push(
			'query' +
				(queryFields.every((x) => x.includes('?:')) ? '?' : '') +
				': { ' +
				queryFields.join(' ') +
				' };',
		);
	return { fields, paramNames, queryNames };
}

function operationBody(op: Dict, method: Method, render: Render, fields: string[]) {
	if (op.requestBody === undefined) return false;
	const rb = object(op.requestBody),
		content = object(rb.content),
		entry = object(content['application/json']);
	if (keys(content).length !== 1 || method === 'get' || method === 'head')
		unsupported('Only JSON request bodies on write methods supported.');
	fields.push('body' + (rb.required === true ? '' : '?') + ': ' + render(entry.schema) + ';');
	return true;
}

function operationResponses(op: Dict, method: Method, render: Render) {
	const responses = object(op.responses),
		result: string[] = [],
		jsonStatuses: string[] = [],
		successStatuses: string[] = [];
	for (const code of keys(responses).filter((k) => /^2[0-9]{2}$/.test(k))) {
		successStatuses.push(code);
		const response = object(responses[code]);
		if (response.$ref !== undefined) unsupported('Response references require full compiler.');
		if (response.content === undefined) {
			result.push('undefined');
			continue;
		}
		const content = object(response.content);
		if (
			keys(content).length !== 1 ||
			!Object.hasOwn(content, 'application/json') ||
			code === '204' ||
			method === 'head'
		)
			unsupported('Only explicit successful JSON responses supported.');
		jsonStatuses.push(code);
		result.push(render(object(content['application/json']).schema));
	}
	if (result.length === 0) unsupported('Operation requires an explicit successful response.');
	return { result, jsonStatuses, successStatuses };
}

function compileOperations(paths: Dict, render: Render) {
	const types: string[] = [],
		defs: Record<string, OperationDef> = {};
	for (const path of keys(paths)) {
		if (
			!/^\/(?:[A-Za-z0-9_~./-]|\{[A-Za-z_][A-Za-z0-9_]*\})*$/.test(path) ||
			path.split('/').some((p) => p === '.' || p === '..') ||
			path.includes('//')
		)
			unsupported('Unsafe or unsupported operation path.');
		const item = object(paths[path]);
		if (item.$ref !== undefined || item.parameters !== undefined)
			unsupported('Path-level refs or parameters require full compiler.');
		for (const method of methods) {
			if (item[method] === undefined) continue;
			const op = object(item[method]),
				name = str(op.operationId);
			if (
				!/^[A-Za-z_][A-Za-z0-9_]{0,100}$/.test(name) ||
				Object.hasOwn(defs, name) ||
				['__proto__', 'constructor', 'prototype'].includes(name)
			)
				unsupported('Unsafe or duplicate operationId.');
			const { fields, paramNames, queryNames } = operationParameters(op, path, render);
			const body = operationBody(op, method, render, fields);
			const { result, jsonStatuses, successStatuses } = operationResponses(op, method, render);
			types.push(
				q(name) +
					': { input: { ' +
					fields.join(' ') +
					' }; output: ' +
					Array.from(new Set(result)).join(' | ') +
					'; };',
			);
			defs[name] = {
				path,
				method: method.toUpperCase(),
				params: paramNames,
				query: queryNames,
				body,
				jsonStatuses,
				successStatuses,
			};
		}
	}
	if (types.length === 0 || types.length > 200) unsupported('Expected 1–200 supported operations.');
	return { types, defs };
}

export function generateFrozenTypescriptSdk(document: Dict): string {
	const components = document.components === undefined ? {} : object(document.components),
		schemas = components.schemas === undefined ? {} : object(components.schemas);
	const paths = object(document.paths);
	if (keys(schemas).length > 200 || keys(paths).length > 200)
		unsupported('Contract exceeds generator bounds.');
	const render = schemaRenderer(schemas);
	const declarations = keys(schemas).map((name) => q(name) + ': ' + render(schemas[name]) + ';');
	const { types, defs } = compileOperations(paths, render);
	const content =
		[
			'// Generated from the immutable OpenAPI contract. Do not edit.',
			'export interface SchemaTypes { ' + declarations.join(' ') + ' }',
			'export interface Operations { ' + types.join(' ') + ' }',
			'const operations = ' + JSON.stringify(defs) + ' as const;',
			'export class FrozenClient {',
			'  private readonly base: URL;',
			'  constructor(baseUrl: string, private readonly token?: string, private readonly transport: typeof fetch = fetch) {',
			'    this.base = new URL(baseUrl);',
			'    if (this.base.protocol !== "https:" || this.base.username || this.base.password || this.base.search || this.base.hash) throw new Error("HTTPS base URL required");',
			'  }',
			'  async request<K extends keyof Operations>(operation: K, input: Operations[K]["input"]): Promise<Operations[K]["output"]> {',
			'    if (!Object.hasOwn(operations, operation)) throw new Error("Unknown operation");',
			'    const definition = operations[operation];',
			'    const value = input as {path?: Record<string, unknown>; query?: Record<string, unknown>; body?: unknown};',
			'    let path: string = definition.path;',
			'    for (const key of definition.params as readonly string[]) {',
			'      const raw = value.path?.[key];',
			'      if (!["string", "number", "boolean"].includes(typeof raw) || raw === "." || raw === ".." || String(raw).includes("/") || String(raw).includes("\\\\")) throw new Error("Invalid path parameter");',
			'      path = path.replaceAll("{" + key + "}", encodeURIComponent(String(raw)));',
			'    }',
			'    const url = new URL(this.base.href); url.pathname = this.base.pathname.replace(/\\/$/, "") + path;',
			'    for (const key of definition.query as readonly string[]) { const raw = value.query?.[key]; if (raw !== undefined) url.searchParams.set(key, String(raw)); }',
			'    const headers = new Headers({Accept: "application/json"}); if (this.token) headers.set("Authorization", "Bearer " + this.token);',
			'    const body = definition.body && value.body !== undefined ? JSON.stringify(value.body) : undefined;',
			'    if (body !== undefined) headers.set("Content-Type", "application/json");',
			'    const response = await this.transport(url, {method: definition.method, headers, body, redirect: "error"});',
			'    if (!response.ok || !(definition.successStatuses as readonly string[]).includes(String(response.status))) throw new Error("HTTP " + response.status);',
			'    return ((definition.jsonStatuses as readonly string[]).includes(String(response.status)) ? await response.json() : undefined) as Operations[K]["output"];',
			'  }',
			'}',
		].join('\n') + '\n';
	if (Buffer.byteLength(content, 'utf8') > 512 * 1024)
		unsupported('Generated source exceeds 512 KiB.');
	return content;
}
