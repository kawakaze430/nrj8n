import { isIP } from 'node:net';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	compileStrictMcpSchema,
	mcpContractDigest,
	validateMcpPayload,
} from '../../prod-batch-3/features/r03-f12-strict-schema';

const namePattern = /^[A-Za-z0-9_.-]{1,128}$/;
const scopePattern = /^[A-Za-z0-9_.:/-]{1,128}$/;
export interface TypedMcpContract {
	name: string;
	inputSchema: Nrj8nJson;
	outputSchema: Nrj8nJson;
	contractDigest: string;
}
export interface TypedMcpDescriptor extends TypedMcpContract {
	requiredScopes: string[];
	nodeType: '@n8n/n8n-nodes-langchain.mcpClient';
	nodeVersion: 1.2;
}
/** Additional strict typed-node endpoint gate. The native MCP client's
 * credential-domain and secure DNS/redirect egress filter remains mandatory. */
export function validateTypedMcpEndpoint(value: string) {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw Error('Invalid typed MCP endpoint.');
	}
	const host = url.hostname
		.toLowerCase()
		.replace(/^\[|\]$/g, '')
		.replace(/\.$/, '');
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.hash ||
		url.port ||
		isIP(host) !== 0 ||
		!host.includes('.') ||
		['localhost', 'local', 'internal', 'lan', 'home', 'onion'].some(
			(x) => host === x || host.endsWith('.' + x),
		)
	)
		throw Error('Typed MCP requires a public HTTPS hostname and native egress validation.');
	return url.origin;
}
function cloneSchema(schema: unknown): Nrj8nJson {
	compileStrictMcpSchema(schema);
	const json = canonicalNrj8nJson(schema);
	if (Buffer.byteLength(json, 'utf8') > 32768) throw Error('Typed MCP schema exceeds 32 KiB.');
	return JSON.parse(json) as Nrj8nJson;
}
export function compileTypedMcpContract(tool: {
	name: string;
	inputSchema: unknown;
	outputSchema?: unknown;
}): TypedMcpContract {
	if (!tool || !namePattern.test(tool.name) || tool.outputSchema === undefined)
		throw Error('Typed MCP tool needs a named input and structured output contract.');
	const inputSchema = cloneSchema(tool.inputSchema),
		outputSchema = cloneSchema(tool.outputSchema);
	return {
		name: tool.name,
		inputSchema,
		outputSchema,
		contractDigest: mcpContractDigest([
			'f48-typed-schema-v1',
			tool.name,
			inputSchema,
			outputSchema,
		]),
	};
}
export function validateTypedMcpInput(contract: TypedMcpContract, args: unknown) {
	return validateMcpPayload(contract.inputSchema, args);
}
export function validateTypedMcpOutput(contract: TypedMcpContract, value: unknown) {
	return validateMcpPayload(contract.outputSchema, value);
}
export function assertTypedMcpPin(contract: TypedMcpContract, pinned: string) {
	if (!/^[a-f0-9]{64}$/.test(pinned) || contract.contractDigest !== pinned)
		throw Error('Typed MCP tool schema changed; review rediscovery before executing.');
}
/** Bounded discovery instead of unbounded recursive cursor traversal. Each
 * response is native SDK data, never guessed from caller-supplied schemas. */
export async function discoverBoundedMcpTools<T>(
	fetchPage: (cursor?: string) => Promise<{ tools: T[]; nextCursor?: string }>,
	deadlineMs = 2000,
) {
	if (!Number.isInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > 10000)
		throw Error('Invalid discovery deadline.');
	const started = performance.now(),
		seen = new Set<string>(),
		tools: T[] = [];
	let cursor: string | undefined;
	for (let page = 0; page < 20; page++) {
		let timer: ReturnType<typeof setTimeout> | undefined;
		try {
			const remaining = Math.floor(deadlineMs - (performance.now() - started));
			if (remaining < 1) throw Error('Typed MCP discovery deadline.');
			const timeout = new Promise<never>((_, reject) => {
				timer = setTimeout(() => reject(Error('Typed MCP discovery deadline.')), remaining);
			});
			const response = await Promise.race([fetchPage(cursor), timeout]);
			if (!Array.isArray(response.tools) || tools.length + response.tools.length > 200)
				throw Error('Typed MCP tool count exceeds bounds.');
			tools.push(...response.tools);
			if (response.nextCursor === undefined) return tools;
			if (
				typeof response.nextCursor !== 'string' ||
				!response.nextCursor ||
				response.nextCursor.length > 1024 ||
				seen.has(response.nextCursor)
			)
				throw Error('Invalid or repeated MCP pagination cursor.');
			cursor = response.nextCursor;
			seen.add(cursor);
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
	}
	throw Error('Typed MCP discovery page limit exceeded.');
}
export function compileTypedMcpCatalog(
	tools: ReadonlyArray<{
		name: string;
		inputSchema: unknown;
		outputSchema?: unknown;
		requiredScopes: string[];
	}>,
	approvedScopes: readonly string[],
) {
	if (
		tools.length < 1 ||
		tools.length > 200 ||
		approvedScopes.length > 64 ||
		!approvedScopes.every((s) => scopePattern.test(s))
	)
		throw Error('MCP catalog exceeds bounds.');
	const approved = new Set(approvedScopes),
		seen = new Set<string>(),
		available: TypedMcpDescriptor[] = [],
		unavailable: Array<{ name: string; reason: 'unsupported_contract' | 'scope_denied' }> = [];
	let budget = 0;
	for (const tool of tools) {
		if (!namePattern.test(tool.name) || seen.has(tool.name))
			throw Error('Duplicate or invalid MCP tool name.');
		seen.add(tool.name);
		if (
			!Array.isArray(tool.requiredScopes) ||
			tool.requiredScopes.length < 1 ||
			tool.requiredScopes.length > 32 ||
			!tool.requiredScopes.every((s) => scopePattern.test(s) && approved.has(s))
		) {
			unavailable.push({ name: tool.name, reason: 'scope_denied' });
			continue;
		}
		try {
			const contract = compileTypedMcpContract(tool);
			const bytes = Buffer.byteLength(canonicalNrj8nJson(contract), 'utf8');
			if (budget + bytes > 524288) throw Error('Catalog schema budget exceeded.');
			budget += bytes;
			available.push({
				...contract,
				requiredScopes: [...new Set(tool.requiredScopes)].sort(),
				nodeType: '@n8n/n8n-nodes-langchain.mcpClient',
				nodeVersion: 1.2,
			});
		} catch {
			unavailable.push({ name: tool.name, reason: 'unsupported_contract' });
		}
	}
	return { available, unavailable };
}
