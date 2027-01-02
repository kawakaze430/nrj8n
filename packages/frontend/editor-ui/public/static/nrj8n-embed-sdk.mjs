/** NRJ8N embedded SDK. Dependency-free ESM; import from your host application's
 * bundle. Obtain the short-lived scoped JWT only from your authenticated host
 * backend. Never embed a signing key or native OAuth token in the browser. */
const UUID = /^[a-f0-9-]{36}$/;
const REF = /^[A-Za-z0-9_.:/-]{1,160}$/;
const STATE = /^[A-Za-z0-9_-]{43}$/;
const record = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeKey = (v) => typeof v === 'string' && v.length > 0 && v.length <= 255;
function configuration(base, projectId, registrationId) {
	const url = new URL(base);
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.search ||
		url.hash ||
		!REF.test(projectId) ||
		!UUID.test(registrationId)
	)
		throw Error('Invalid embedded service configuration.');
	return new URL(
		url.pathname.replace(/\/?$/, '/') +
			'api/v2/nrj8n/embedded-ipaas/' +
			encodeURIComponent(projectId) +
			'/client/' +
			encodeURIComponent(registrationId),
		url.origin,
	);
}
export class Nrj8nEmbedClient {
	#url;
	#tokenProvider;
	#fetch;
	#registrationId;
	constructor({ baseUrl, projectId, registrationId, getToken, fetcher = globalThis.fetch }) {
		if (typeof getToken !== 'function' || typeof fetcher !== 'function')
			throw Error('An authenticated token provider is required.');
		this.#url = configuration(baseUrl, projectId, registrationId);
		this.#tokenProvider = getToken;
		this.#fetch = fetcher;
		this.#registrationId = registrationId;
	}
	async #token() {
		const token = await this.#tokenProvider();
		if (
			typeof token !== 'string' ||
			token.length > 10000 ||
			!token.split('.').every((x) => /^[A-Za-z0-9_-]+$/.test(x)) ||
			token.split('.').length !== 3
		)
			throw Error('Invalid scoped session token.');
		return token;
	}
	async #request(body, token, signal) {
		const response = await this.#fetch(this.#url, {
			method: 'POST',
			credentials: 'omit',
			redirect: 'error',
			cache: 'no-store',
			headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
			body: JSON.stringify(body),
			signal,
		});
		if (!response.ok)
			throw Error('Embedded operation refused or unavailable (' + response.status + ').');
		const raw = await response.json();
		if (!record(raw) || !record(raw.data)) throw Error('Invalid native embedded response.');
		return raw.data;
	}
	async request(body, signal) {
		return await this.#request(body, await this.#token(), signal);
	}
	async connections(signal) {
		const data = await this.request({ action: 'connections' }, signal);
		if (
			data.registrationId !== this.#registrationId ||
			!Array.isArray(data.connections) ||
			data.connections.length > 100 ||
			!data.connections.every(
				(c) =>
					record(c) &&
					typeof c.id === 'string' &&
					UUID.test(c.id) &&
					typeof c.providerRef === 'string' &&
					typeof c.accountRef === 'string' &&
					c.status === 'active',
			)
		)
			throw Error('Invalid customer connection response.');
		return data.connections.map(({ id, providerRef, accountRef }) => ({
			id,
			providerRef,
			accountRef,
		}));
	}
	async compile(dag, key = crypto.randomUUID(), signal) {
		if (!safeKey(key)) throw Error('Idempotency key required.');
		const data = await this.request({ action: 'compile', idempotencyKey: key, dag }, signal);
		if (
			typeof data.compileId !== 'string' ||
			typeof data.compilerDigest !== 'string' ||
			!Number.isSafeInteger(data.cost) ||
			data.cost < 1
		)
			throw Error('Invalid native compile receipt.');
		return data;
	}
	async execute(dag, key = crypto.randomUUID(), signal) {
		if (!safeKey(key)) throw Error('Idempotency key required.');
		const data = await this.request({ action: 'execute', idempotencyKey: key, dag }, signal);
		if (
			!record(data.result) ||
			typeof data.result.id !== 'string' ||
			!UUID.test(data.result.id) ||
			data.result.status !== 'queued' ||
			!Number.isSafeInteger(data.result.cost)
		)
			throw Error('Invalid execution queue receipt.');
		return data.result;
	}
	async invocation(id, signal) {
		if (!UUID.test(id)) throw Error('Invalid invocation identity.');
		const data = await this.request({ action: 'invocation', id }, signal);
		if (data.id !== id || !['queued', 'accepted', 'failed'].includes(data.status))
			throw Error('Invalid invocation proof.');
		return data;
	}
	async revokeConnection(id, key = crypto.randomUUID(), signal) {
		if (!UUID.test(id) || !safeKey(key)) throw Error('Invalid connection revoke request.');
		const data = await this.request(
			{ action: 'revoke-connection', id, idempotencyKey: key },
			signal,
		);
		if (!record(data.result) || data.result.id !== id || data.result.status !== 'revoked')
			throw Error('Invalid revocation receipt.');
		return data.result;
	}
	/** Call directly from a user click. The popup detaches its opener before
	 * navigating and sends a state-bound message only on the host origin. */
	async connect(providerRef, signal) {
		if (!REF.test(providerRef) || typeof BroadcastChannel !== 'function')
			throw Error('Invalid provider or browser lacks secure popup support.');
		const popup = window.open('about:blank', '_blank', 'popup,width=620,height=740');
		if (!popup) throw Error('Allow the authorization popup and retry.');
		popup.opener = null;
		let channel, timer, watch;
		try {
			const token = await this.#token(),
				begin = await this.#request(
					{ action: 'oauth-begin', input: { providerRef } },
					token,
					signal,
				);
			const url = new URL(begin.authorizationUrl),
				state = url.searchParams.get('state'),
				redirect = new URL(url.searchParams.get('redirect_uri') ?? '');
			if (
				url.protocol !== 'https:' ||
				url.username ||
				url.password ||
				url.hash ||
				!state ||
				!STATE.test(state) ||
				redirect.origin !== window.location.origin ||
				url.searchParams.get('code_challenge_method') !== 'S256' ||
				!Number.isFinite(begin.expiresAtMs) ||
				begin.expiresAtMs <= Date.now() ||
				begin.expiresAtMs > Date.now() + 300000
			)
				throw Error('Invalid native OAuth authorization receipt.');
			const code = await new Promise((resolve, reject) => {
				channel = new BroadcastChannel('nrj8n-embed-oauth:' + state);
				channel.onmessage = (event) => {
					const data = event.data;
					if (!record(data) || data.state !== state) return;
					if (data.error) {
						reject(Error('Authorization refused.'));
						return;
					}
					if (typeof data.code === 'string' && data.code.length > 0 && data.code.length <= 4096)
						resolve(data.code);
				};
				timer = setTimeout(
					() => reject(Error('Authorization expired.')),
					Math.max(1, begin.expiresAtMs - Date.now()),
				);
				watch = setInterval(() => {
					if (signal?.aborted) reject(Error('Authorization cancelled.'));
				}, 250);
				popup.location.replace(url.href);
			});
			const data = await this.#request(
				{ action: 'oauth-finish', input: { state, code } },
				token,
				signal,
			);
			if (
				!UUID.test(data.id) ||
				data.status !== 'active' ||
				data.providerRef !== providerRef ||
				typeof data.accountRef !== 'string'
			)
				throw Error('Invalid native OAuth connection receipt.');
			return { id: data.id, providerRef: data.providerRef, accountRef: data.accountRef };
		} finally {
			clearTimeout(timer);
			clearInterval(watch);
			channel?.close();
			if (!popup.closed) popup.close();
		}
	}
}
/** Serve an HTTPS callback page on the registered host origin. Only the code
 * and opaque state are forwarded; clear the query from history immediately. */
export function handleEmbedOAuthCallback() {
	const url = new URL(window.location.href),
		state = url.searchParams.get('state'),
		code = url.searchParams.get('code'),
		error = url.searchParams.has('error');
	window.history.replaceState(null, '', url.pathname + url.hash);
	if (!state || !STATE.test(state) || (!error && (!code || code.length > 4096)))
		throw Error('Invalid OAuth callback.');
	const channel = new BroadcastChannel('nrj8n-embed-oauth:' + state);
	channel.postMessage(error ? { state, error: true } : { state, code });
	channel.close();
	window.close();
}
const HTMLElementBase = globalThis.HTMLElement ?? class {};
const element = (name, text) => {
	const e = document.createElement(name);
	if (text !== undefined) e.textContent = text;
	return e;
};
const field = (label, value = '') => {
	const wrap = element('label', label),
		input = element('input');
	input.value = value;
	wrap.append(input);
	return { wrap, input };
};
const button = (name, fn) => {
	const e = element('button', name);
	e.type = 'button';
	e.addEventListener('click', fn);
	return e;
};
const css =
	':host{display:block;font:14px system-ui;color:#202124}section{border:1px solid #ccc;border-radius:8px;padding:16px}label{display:flex;flex-direction:column;gap:4px}input,select,textarea,button{font:inherit;padding:7px;border:1px solid #bbb;border-radius:4px}button{cursor:pointer;background:#f3f5f7}button:disabled{cursor:not-allowed}fieldset{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}li{margin:6px 0;overflow-wrap:anywhere}output{display:block;white-space:pre-wrap;overflow-wrap:anywhere;padding:10px}textarea{min-width:230px;min-height:70px}.actions{display:flex;gap:8px;flex-wrap:wrap}';
export class Nrj8nEmbedElement extends HTMLElementBase {
	#root;
	#client;
	#brand = 'Automations';
	#nodes = [];
	#edges = [];
	#connections = [];
	#busy = false;
	#status = '';
	#controller;
	#executeKey = '';
	#compileKey = '';
	#revision = 0;
	#invocationId = '';
	constructor() {
		super();
		this.#root = this.attachShadow({ mode: 'open' });
	}
	configure({ client, brandName = 'Automations' }) {
		if (
			!(client instanceof Nrj8nEmbedClient) ||
			typeof brandName !== 'string' ||
			brandName.length > 120
		)
			throw Error('Valid native embed client required.');
		this.#controller?.abort();
		this.#controller = undefined;
		this.#busy = false;
		this.#revision++;
		this.#client = client;
		this.#brand = brandName;
		this.#connections = [];
		this.#nodes = [];
		this.#edges = [];
		this.#status = '';
		this.#executeKey = '';
		this.#compileKey = '';
		this.#invocationId = '';
		this.#render();
	}
	connectedCallback() {
		this.#render();
	}
	disconnectedCallback() {
		this.#controller?.abort();
		this.#controller = undefined;
		this.#busy = false;
		this.#revision++;
	}
	#changed() {
		this.#executeKey = '';
		this.#compileKey = '';
		this.#invocationId = '';
		this.#revision++;
		this.#render();
	}
	#dag() {
		return { nodes: this.#nodes.map((n) => ({ ...n })), edges: this.#edges.map((e) => ({ ...e })) };
	}
	#message(text) {
		this.#status = text;
		this.#render();
	}
	async #work(fn) {
		if (this.#busy || !this.#client) return;
		const controller = new AbortController(),
			revision = this.#revision,
			client = this.#client;
		this.#controller = controller;
		this.#busy = true;
		this.#status = 'Waiting for native evidence…';
		this.#render();
		const commit = (fn) => {
			if (
				this.#revision === revision &&
				this.#controller === controller &&
				!controller.signal.aborted
			)
				fn();
		};
		try {
			await fn(client, controller.signal, commit);
		} catch (e) {
			commit(() => {
				this.#status = e instanceof Error ? e.message : 'Embedded request failed.';
			});
		} finally {
			if (this.#controller === controller) {
				this.#busy = false;
				this.#controller = undefined;
				this.#render();
			}
		}
	}
	#render() {
		const root = this.#root;
		root.replaceChildren();
		const style = element('style', css),
			box = element('section'),
			heading = element('h2', this.#brand);
		box.append(heading);
		if (!this.#client) {
			box.append(element('p', 'Connect a customer-scoped native session.'));
			root.append(style, box);
			return;
		}
		const connections = element('fieldset'),
			provider = field('Trusted OAuth provider'),
			list = element('ul');
		connections.append(element('legend', 'Customer connections'), provider.wrap);
		for (const c of this.#connections) {
			const li = element('li', c.providerRef + ' — ' + c.accountRef + ' '),
				remove = button(
					'Revoke connection',
					() =>
						void this.#work(async (client, signal, commit) => {
							await client.revokeConnection(c.id, crypto.randomUUID(), signal);
							const values = await client.connections(signal);
							commit(() => {
								this.#connections = values;
								this.#status = 'Native revocation queued.';
							});
						}),
				);
			li.append(remove);
			list.append(li);
		}
		connections.append(
			button('Connect account', () => {
				const value = provider.input.value.trim();
				void this.#work(async (client, signal, commit) => {
					await client.connect(value, signal);
					const values = await client.connections(signal);
					commit(() => {
						this.#connections = values;
						this.#status = 'Customer connection authorized.';
					});
				});
			}),
			button(
				'Refresh connections',
				() =>
					void this.#work(async (client, signal, commit) => {
						const values = await client.connections(signal);
						commit(() => {
							this.#connections = values;
							this.#status = 'Connection evidence refreshed.';
						});
					}),
			),
			list,
		);
		const builder = element('fieldset'),
			id = field('Node ID'),
			type = field('Native node type'),
			params = element('textarea'),
			label = element('label', 'Node parameters (JSON)'),
			select = element('select');
		params.value = '{}';
		label.append(params);
		select.append(new Option('No credential connection', ''));
		for (const c of this.#connections)
			select.append(new Option(c.providerRef + ' — ' + c.accountRef, c.id));
		builder.append(
			element('legend', 'Build workflow nodes'),
			id.wrap,
			type.wrap,
			label,
			select,
			button('Add node', () => {
				try {
					const nodeId = id.input.value.trim(),
						nodeType = type.input.value.trim(),
						p = JSON.parse(params.value);
					if (
						!REF.test(nodeId) ||
						!REF.test(nodeType) ||
						!record(p) ||
						this.#nodes.some((n) => n.id === nodeId) ||
						this.#nodes.length >= 64
					)
						throw Error('Invalid or duplicate node.');
					this.#nodes.push({
						id: nodeId,
						type: nodeType,
						parameters: p,
						...(select.value ? { connectionRef: select.value } : {}),
					});
					this.#changed();
				} catch (e) {
					this.#message(e.message);
				}
			}),
		);
		const nodeList = element('ul');
		for (const n of this.#nodes) {
			const li = element('li', n.id + ' — ' + n.type + ' ');
			li.append(
				button('Remove node', () => {
					this.#nodes = this.#nodes.filter((x) => x.id !== n.id);
					this.#edges = this.#edges.filter((e) => e.from !== n.id && e.to !== n.id);
					this.#changed();
				}),
			);
			nodeList.append(li);
		}
		builder.append(nodeList);
		const edge = element('fieldset'),
			from = element('select'),
			to = element('select'),
			edgeList = element('ul');
		for (const n of this.#nodes) {
			from.append(new Option(n.id, n.id));
			to.append(new Option(n.id, n.id));
		}
		for (const e of this.#edges) {
			const li = element('li', e.from + ' → ' + e.to + ' ');
			li.append(
				button('Remove edge', () => {
					this.#edges = this.#edges.filter((x) => x !== e);
					this.#changed();
				}),
			);
			edgeList.append(li);
		}
		edge.append(
			element('legend', 'Workflow edges'),
			element('span', 'From'),
			from,
			element('span', 'To'),
			to,
			button('Add edge', () => {
				if (
					!from.value ||
					!to.value ||
					from.value === to.value ||
					this.#edges.length >= 256 ||
					this.#edges.some((e) => e.from === from.value && e.to === to.value)
				) {
					this.#message('Invalid or duplicate edge.');
					return;
				}
				this.#edges.push({ from: from.value, to: to.value });
				this.#changed();
			}),
			edgeList,
		);
		const actions = element('div');
		actions.className = 'actions';
		actions.append(
			button('Compile workflow', () => {
				this.#compileKey ||= crypto.randomUUID();
				const dag = this.#dag(),
					key = this.#compileKey;
				void this.#work(async (client, signal, commit) => {
					const r = await client.compile(dag, key, signal);
					commit(() => {
						this.#status = 'Native compile verified. Quota cost: ' + r.cost;
					});
				});
			}),
			button('Queue execution', () => {
				this.#executeKey ||= crypto.randomUUID();
				const dag = this.#dag(),
					key = this.#executeKey;
				void this.#work(async (client, signal, commit) => {
					const r = await client.execute(dag, key, signal);
					commit(() => {
						this.#invocationId = r.id;
						this.#status = 'Execution reserved and queued. Cost: ' + r.cost;
					});
				});
			}),
		);
		if (this.#invocationId)
			actions.append(
				button('Check execution receipt', () => {
					const id = this.#invocationId;
					void this.#work(async (client, signal, commit) => {
						const r = await client.invocation(id, signal);
						commit(() => {
							this.#status =
								'Native execution state: ' +
								r.status +
								(r.executionId ? ' (' + r.executionId + ')' : '');
						});
					});
				}),
			);
		const output = element('output', this.#status);
		output.setAttribute('role', 'status');
		box.append(connections, builder, edge, actions, output);
		if (this.#busy)
			for (const e of box.querySelectorAll('button,input,textarea,select')) e.disabled = true;
		root.append(style, box);
	}
}
export function registerNrj8nEmbed(tag = 'nrj8n-embed') {
	if (typeof customElements === 'undefined') throw Error('Web Components are not supported.');
	const existing = customElements.get(tag);
	if (existing && existing !== Nrj8nEmbedElement)
		throw Error('Embedded element name is already registered.');
	if (!existing) customElements.define(tag, Nrj8nEmbedElement);
	return tag;
}
/** React 18+ adapter. Hooks are supplied by the host's existing React runtime. */
export function createNrj8nReactEmbed(React) {
	const tag = registerNrj8nEmbed();
	return function Nrj8nReactEmbed({ client, brandName }) {
		const ref = React.useRef(null);
		React.useEffect(() => {
			ref.current?.configure({ client, brandName });
		}, [client, brandName]);
		return React.createElement(tag, { ref });
	};
}
