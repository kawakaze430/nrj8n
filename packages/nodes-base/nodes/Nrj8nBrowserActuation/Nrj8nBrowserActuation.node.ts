import { createHash, createPublicKey, verify } from 'node:crypto';
import type {
	IDataObject,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	IExecuteFunctions,
	IWebhookFunctions,
	IWebhookResponseData,
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError, WAIT_INDEFINITELY } from 'n8n-workflow';
const Ref = /^[A-Za-z0-9_.:/-]{1,160}$/,
	Digest = /^[a-f0-9]{64}$/;
const obj = (v: unknown): v is Record<string, unknown> =>
	v !== null &&
	typeof v === 'object' &&
	!Array.isArray(v) &&
	(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
function canonical(v: unknown): string {
	if (
		v === null ||
		typeof v === 'string' ||
		typeof v === 'boolean' ||
		(typeof v === 'number' && Number.isFinite(v))
	)
		return JSON.stringify(v);
	if (Array.isArray(v)) {
		const out: string[] = [];
		for (let i = 0; i < v.length; i++) {
			if (!Object.hasOwn(v, i)) throw Error('Invalid JSON array.');
			out.push(canonical(v[i]));
		}
		return '[' + out.join(',') + ']';
	}
	if (obj(v)) {
		return (
			'{' +
			Object.keys(v)
				.sort()
				.map((k) => JSON.stringify(k) + ':' + canonical(v[k]))
				.join(',') +
			'}'
		);
	}
	throw Error('Invalid JSON data.');
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');
const text = (v: unknown): v is string => typeof v === 'string' && Ref.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && Digest.test(v);
function nativeUrl(base: string, project: string, workflow: string) {
	const u = new URL(base);
	if (
		u.protocol !== 'https:' ||
		u.username ||
		u.password ||
		u.search ||
		u.hash ||
		!Ref.test(project) ||
		!Ref.test(workflow)
	)
		throw Error('Invalid native bridge base.');
	return (
		u.origin +
		u.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/browser-actuation/' +
		encodeURIComponent(project) +
		'/' +
		encodeURIComponent(workflow) +
		'/node'
	);
}
function verifyBody(
	raw: unknown,
	pem: string,
	actual: { projectId: string; workflowId: string; nodeId: string; requestPath: string },
) {
	if (
		!obj(raw) ||
		!obj(raw.body) ||
		typeof raw.signature !== 'string' ||
		!/^[a-f0-9]{128}$/.test(raw.signature)
	)
		throw Error('Invalid native callback.');
	const b = raw.body,
		key = createPublicKey(pem);
	if (
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonical(['nrj8n-r15-node-completion-v1', b])),
			key,
			Buffer.from(raw.signature, 'hex'),
		)
	)
		throw Error('Invalid native callback signature.');
	if (
		b.tenantId !== actual.projectId ||
		b.workspaceId !== actual.projectId ||
		b.workflowId !== actual.workflowId ||
		b.nodeId !== actual.nodeId ||
		!text(b.executionId) ||
		!hex(b.operationId) ||
		!hex(b.eventDigest) ||
		!hex(b.checkpointDigest) ||
		!hex(b.inputDigest) ||
		(b.status !== 'succeeded' && b.status !== 'failed' && b.status !== 'aborted') ||
		!Array.isArray(b.initialInput) ||
		!b.initialInput.every(obj) ||
		digest(b.initialInput) !== b.inputDigest ||
		!Array.isArray(b.outputs) ||
		b.outputs.length > 100
	)
		throw Error('Invalid exact native execution scope.');
	const path = new URL(actual.requestPath, 'https://native.invalid').pathname
		.split('/')
		.filter(Boolean)
		.map(decodeURIComponent);
	if (path.at(-1) !== b.executionId) throw Error('Native execution resume path mismatch.');
	return b;
}
function artifactBytes(raw: unknown) {
	if (
		!obj(raw) ||
		!obj(raw.artifact) ||
		typeof raw.encodedBytes !== 'string' ||
		raw.encodedBytes.length > 6 * 1024 * 1024
	)
		throw Error('Invalid R15 artifact.');
	const a = raw.artifact;
	if (
		!text(a.id) ||
		!hex(a.sha256) ||
		typeof a.size !== 'number' ||
		!Number.isSafeInteger(a.size) ||
		a.size < 1 ||
		a.size > 4 * 1024 * 1024 ||
		typeof a.ordinal !== 'number' ||
		!Number.isSafeInteger(a.ordinal)
	)
		throw Error('Invalid R15 artifact scope.');
	const bytes = Buffer.from(raw.encodedBytes, 'base64');
	if (
		bytes.length !== a.size ||
		bytes.toString('base64') !== raw.encodedBytes ||
		createHash('sha256').update(bytes).digest('hex') !== a.sha256
	)
		throw Error('R15 artifact checksum mismatch.');
	if (a.kind === 'json' && a.mime === 'application/json' && bytes.length <= 262144) {
		const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
		canonical(value);
		return { id: a.id, ordinal: a.ordinal, kind: 'json' as const, value, bytes };
	}
	if (
		a.kind === 'screenshot' &&
		((a.mime === 'image/png' &&
			bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'))) ||
			(a.mime === 'image/jpeg' && bytes.subarray(0, 3).equals(Buffer.from('ffd8ff', 'hex'))))
	)
		return {
			id: a.id,
			ordinal: a.ordinal,
			kind: 'screenshot' as const,
			mime: a.mime as string,
			bytes,
		};
	throw Error('Unsupported R15 artifact.');
}
export class Nrj8nBrowserActuation implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'NRJ8N Browser Actuation (R15)',
		name: 'nrj8nBrowserActuation',
		group: ['organization'],
		version: 1,
		description:
			'Request approved R15 browser actuation and wait for human-gated signed terminal evidence',
		defaults: { name: 'R15 Browser Actuation' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main, NodeConnectionTypes.Main],
		outputNames: ['Succeeded', 'Failed or aborted'],
		credentials: [{ name: 'nrj8nR15BrowserApi', required: true }],
		webhooks: [
			{
				name: 'default',
				httpMethod: 'POST',
				responseMode: 'onReceived',
				path: '',
				restartWebhook: true,
			},
		],
		properties: [
			{
				displayName: 'Trusted Portal Profile',
				name: 'profileRef',
				type: 'string',
				default: '',
				required: true,
			},
			{
				displayName: 'Target Portal URL',
				name: 'targetPortalUrl',
				type: 'string',
				default: '',
				required: true,
			},
			{
				displayName: 'Actuation Goal',
				name: 'actuationGoal',
				type: 'string',
				typeOptions: { rows: 4 },
				default: '',
				required: true,
			},
			{
				displayName:
					'2FA and CAPTCHA challenges require human action in R15. The node never automatically resolves or bypasses them.',
				name: 'hitlNotice',
				type: 'notice',
				default: '',
			},
		],
	};
	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const context = this;
		const node = context.getNode(),
			workflowId = context.getWorkflow().id,
			executionId = context.getExecutionId(),
			items = context.getInputData();
		try {
			if (
				!workflowId ||
				!Ref.test(workflowId) ||
				!Ref.test(executionId) ||
				!Ref.test(node.id) ||
				!items.length ||
				items.length > 100 ||
				items.some((item) => item.binary && Object.keys(item.binary).length)
			)
				throw Error('Unsupported native input scope or binary input.');
			const creds = await context.getCredentials('nrj8nR15BrowserApi'),
				projectId = String(creds.projectId),
				token = String(creds.token),
				url = nativeUrl(String(creds.serviceUrl), projectId, workflowId),
				resumeUrl = context.evaluateExpression('{{ $execution.resumeUrl }}', 0),
				runIndex = context.evaluateExpression('{{ $runIndex }}', 0);
			if (
				typeof resumeUrl !== 'string' ||
				typeof runIndex !== 'number' ||
				!Number.isSafeInteger(runIndex) ||
				runIndex < 0 ||
				!token ||
				token.length < 32
			)
				throw Error('Native wait capability unavailable.');
			const input = items.map((item) => item.json),
				inputDigest = digest(input);
			if (Buffer.byteLength(canonical(input), 'utf8') > 262144)
				throw Error('Native input exceeds supported checkpoint size.');
			const raw: unknown = await context.helpers.httpRequest({
				url,
				method: 'POST',
				headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
				body: {
					idempotencyKey: digest([executionId, node.id, runIndex, inputDigest]),
					input: {
						workspaceId: projectId,
						workflowId,
						executionId,
						nodeId: node.id,
						profileRef: context.getNodeParameter('profileRef', 0),
						nativeResumeUrl: resumeUrl,
						targetPortalUrl: context.getNodeParameter('targetPortalUrl', 0),
						actuationGoal: context.getNodeParameter('actuationGoal', 0),
						initialInput: input,
					},
				},
				json: true,
				disableFollowRedirect: true,
				timeout: 15000,
				maxResponseBodyBytes: 262144,
			});
			if (
				!obj(raw) ||
				!obj(raw.data) ||
				!obj(raw.data.result) ||
				raw.data.result.status !== 'queued' ||
				!hex(raw.data.result.operationId)
			)
				throw Error('Native R15 queue receipt invalid.');
			await context.putExecutionToWait(WAIT_INDEFINITELY, { acceptsResumeRequest: true });
			return [items, []];
		} catch {
			throw new NodeOperationError(
				node,
				'R15 actuation could not be securely queued. Verify the native bridge, scoped credential, portal policy and supported checkpoint input.',
			);
		}
	}
	async webhook(this: IWebhookFunctions): Promise<IWebhookResponseData> {
		const context = this;
		const req = context.getRequestObject(),
			res = context.getResponseObject(),
			node = context.getNode();
		try {
			const creds = await context.getCredentials('nrj8nR15BrowserApi'),
				workflowId = context.getWorkflow().id;
			if (!workflowId) throw Error('Workflow scope unavailable.');
			const body = verifyBody(context.getBodyData(), String(creds.callbackPublicKey), {
				projectId: String(creds.projectId),
				workflowId,
				nodeId: node.id,
				requestPath: req.originalUrl,
			});
			const outputs = body.outputs as unknown[],
				extracted: unknown[] = [],
				binary: NonNullable<INodeExecutionData['binary']> = {},
				ids = new Set<string>();
			let bytes = 0;
			for (let i = 0; i < outputs.length; i++) {
				const item = artifactBytes(outputs[i]);
				if (item.ordinal !== i + 1 || ids.has(item.id))
					throw Error('R15 artifact sequence mismatch.');
				ids.add(item.id);
				bytes += item.bytes.length;
				if (bytes > 8 * 1024 * 1024) throw Error('R15 output exceeds bound.');
				if (item.kind === 'json') extracted.push(item.value);
				else
					binary['screenshot_' + item.ordinal] = await context.helpers.prepareBinaryData(
						item.bytes,
						'screenshot-' + item.ordinal + (item.mime === 'image/png' ? '.png' : '.jpg'),
						item.mime,
					);
			}
			const data = {
				operationId: body.operationId,
				eventDigest: body.eventDigest,
				checkpointDigest: body.checkpointDigest,
				status: body.status,
				initialInput: body.initialInput,
				extractedJson: extracted,
			} as unknown as IDataObject;
			const result = { json: data, binary };
			return {
				webhookResponse: { status: 'accepted' },
				workflowData: body.status === 'succeeded' ? [[result], []] : [[], [result]],
			};
		} catch {
			res.status(403).end('Native R15 callback evidence refused.');
			return { noWebhookResponse: true };
		}
	}
}
