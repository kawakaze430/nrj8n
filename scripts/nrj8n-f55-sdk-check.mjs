import assert from 'node:assert/strict';
import {
	Nrj8nEmbedClient,
	createNrj8nReactEmbed,
} from '../packages/frontend/editor-ui/public/static/nrj8n-embed-sdk.mjs';
const registrationId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
	invocationId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
	connectionId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const dag = { nodes: [{ id: 'a', type: 'native.trigger', parameters: {} }], edges: [] },
	url =
		'https://nrj8n.example.test/base/api/v2/nrj8n/embedded-ipaas/project/client/' + registrationId;
let calls = 0,
	wrongTenant = false;
const fetcher = async (input, init) => {
	calls++;
	assert.equal(String(input), url);
	assert.equal(init.credentials, 'omit');
	assert.equal(init.redirect, 'error');
	assert.equal(init.cache, 'no-store');
	assert.equal(init.headers.Authorization, 'Bearer aaa.bbb.ccc');
	assert.equal(init.headers['Content-Type'], 'application/json');
	assert(!String(input).includes('aaa.bbb.ccc'));
	const body = JSON.parse(init.body);
	let data;
	switch (body.action) {
		case 'connections':
			data = {
				registrationId: wrongTenant ? invocationId : registrationId,
				connections: [
					{
						id: connectionId,
						providerRef: 'provider',
						accountRef: 'opaque-account',
						status: 'active',
						credentialRef: 'never-returned',
					},
				],
			};
			break;
		case 'compile':
			assert.deepEqual(body.dag, dag);
			data = { compileId: 'compile', compilerDigest: 'a'.repeat(64), cost: 1 };
			break;
		case 'execute':
			assert.deepEqual(body.dag, dag);
			assert.equal(body.idempotencyKey, 'stable-execute');
			data = { result: { id: invocationId, status: 'queued', cost: 1 }, deduplicated: false };
			break;
		case 'invocation':
			assert.equal(body.id, invocationId);
			data = { id: invocationId, status: 'accepted' };
			break;
		case 'revoke-connection':
			assert.equal(body.id, connectionId);
			data = { result: { id: connectionId, status: 'revoked' } };
			break;
		default:
			throw Error('Unexpected SDK operation.');
	}
	return new Response(JSON.stringify({ data }));
};
const client = new Nrj8nEmbedClient({
	baseUrl: 'https://nrj8n.example.test/base/',
	projectId: 'project',
	registrationId,
	getToken: async () => 'aaa.bbb.ccc',
	fetcher,
});
for (let i = 0; i < 100; i++) {
	assert.deepEqual(await client.connections(), [
		{ id: connectionId, providerRef: 'provider', accountRef: 'opaque-account' },
	]);
	assert.equal((await client.compile(dag, 'stable-compile')).cost, 1);
	assert.equal((await client.execute(dag, 'stable-execute')).status, 'queued');
	assert.equal((await client.invocation(invocationId)).status, 'accepted');
	assert.equal((await client.revokeConnection(connectionId, 'stable-revoke')).status, 'revoked');
}
wrongTenant = true;
await assert.rejects(() => client.connections(), /Invalid customer connection/);
assert.throws(
	() =>
		new Nrj8nEmbedClient({
			baseUrl: 'http://nrj8n.example.test/',
			projectId: 'project',
			registrationId,
			getToken: async () => 'aaa.bbb.ccc',
		}),
	/Invalid embedded service/,
);
assert.throws(
	() =>
		new Nrj8nEmbedClient({
			baseUrl: 'https://nrj8n.example.test/?token=bad',
			projectId: 'project',
			registrationId,
			getToken: async () => 'aaa.bbb.ccc',
		}),
	/Invalid embedded service/,
);
const bad = new Nrj8nEmbedClient({
	baseUrl: 'https://nrj8n.example.test/base/',
	projectId: 'project',
	registrationId,
	getToken: async () => 'bad-token',
	fetcher,
});
await assert.rejects(() => bad.connections(), /Invalid scoped session token/);
assert.equal(calls, 501);
const registry = new Map();
globalThis.customElements = { get: (k) => registry.get(k), define: (k, v) => registry.set(k, v) };
let configured;
const React = {
	useRef: () => ({
		current: {
			configure: (props) => {
				configured = props;
			},
		},
	}),
	useEffect: (fn) => fn(),
	createElement: (tag, props) => ({ tag, props }),
};
const Component = createNrj8nReactEmbed(React),
	view = Component({ client, brandName: 'OEM' });
assert.equal(view.tag, 'nrj8n-embed');
assert.equal(configured.client, client);
assert.equal(configured.brandName, 'OEM');
assert.equal(registry.size, 1);
console.log(
	'500 actual SDK operations, 4 rejection cases and React adapter verified without browser persistence',
);
