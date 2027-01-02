import { randomBytes } from 'node:crypto';
import { deriveDeviceId, signDevice, verifyDevice } from '../nrj8n-crdt-device';

describe('F22 device identity', () => {
	it('binds deterministic retry identity and signed device to tenant, actor, document and session', () => {
		const key = randomBytes(32),
			scope = {
				tenantId: 'project-a',
				actorId: 'actor-a',
				sessionGeneration: 4,
				snapshotId: 'document-a',
			},
			now = 100000;
		const client = deriveDeviceId(key, scope, 'tab-one');
		expect(client).toBe(deriveDeviceId(key, scope, 'tab-one'));
		expect(client).not.toBe(deriveDeviceId(key, scope, 'tab-two'));
		const token = signDevice(key, scope, client, now);
		expect(verifyDevice(key, scope, token, now)).toMatchObject({ ...scope, clientId: client });
		for (const changed of [
			{ ...scope, tenantId: 'project-b' },
			{ ...scope, actorId: 'actor-b' },
			{ ...scope, snapshotId: 'document-b' },
			{ ...scope, sessionGeneration: 5 },
		])
			expect(verifyDevice(key, changed, token, now)).toBeNull();
		expect(verifyDevice(randomBytes(32), scope, token, now)).toBeNull();
		expect(verifyDevice(key, scope, token + '.', now)).toBeNull();
		expect(verifyDevice(key, scope, token, now + 86400000)).toBeNull();
		expect(verifyDevice(key, scope, token, now - 1)).toBeNull();
	});
});
