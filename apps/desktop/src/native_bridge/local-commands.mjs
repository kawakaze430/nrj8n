import { validDesktopId } from '../../../../packages/core/src/prod-batch-8/features/r03-f39-desktop-protocol.ts';

const NAMESPACE = 'invoke://local/standalone_desktop_app_n8n_local_automation_stud';
function requireShape(value, keys) {
	if (
		!value ||
		typeof value !== 'object' ||
		Array.isArray(value) ||
		(Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
		Object.keys(value).length !== keys.length ||
		!keys.every((key) => Object.hasOwn(value, key))
	) {
		throw new TypeError('Invalid local desktop command input.');
	}
}
function revision(value) {
	if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Invalid revision.');
}
function document(value) {
	if (!validDesktopId(value)) throw new TypeError('Invalid document id.');
}

/** Allowlisted local command dispatcher; shared R10/R11 native shell must bind
 * it only to an authorized renderer. Never exposes the encryption key, file
 * paths, arbitrary IPC, network transport, receipt application or shell execution. */
export function createLocalDesktopBridge(store) {
	return (route, body = {}) => {
		if (typeof route !== 'string' || !route.startsWith(NAMESPACE + '/'))
			throw new Error('Unknown local desktop route.');
		const action = route.slice(NAMESPACE.length + 1);
		switch (action) {
			case 'state':
				requireShape(body, []);
				return store.state;
			case 'document/list':
				requireShape(body, []);
				return store.list();
			case 'document/get':
				requireShape(body, ['id']);
				document(body.id);
				return store.get(body.id);
			case 'document/put':
				requireShape(body, ['id', 'expectedRevision', 'document']);
				document(body.id);
				revision(body.expectedRevision);
				return store.put(body.id, body.expectedRevision, body.document);
			case 'document/delete':
				requireShape(body, ['id', 'expectedRevision']);
				document(body.id);
				revision(body.expectedRevision);
				return store.delete(body.id, body.expectedRevision);
			case 'conflicts/list':
				requireShape(body, []);
				return store.listConflicts();
			case 'conflicts/keep-local':
				requireShape(body, ['id', 'expectedRevision', 'confirmedServerRevision']);
				document(body.id);
				revision(body.expectedRevision);
				revision(body.confirmedServerRevision);
				return store.rebaseLocal(body.id, body.expectedRevision, body.confirmedServerRevision);
			case 'air-gap/enable':
				requireShape(body, []);
				store.setAirGapped(true);
				return store.state;
			default:
				throw new Error('Unknown or privileged local desktop route.');
		}
	};
}
