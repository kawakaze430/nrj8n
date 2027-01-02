import type { Logger } from '@n8n/backend-common';
import type { DatabaseConfig } from '@n8n/config';
import type { DataSource } from '@n8n/db';
import type { InstanceSettings } from 'n8n-core';
import { mock } from 'vitest-mock-extended';

import { Nrj8nBrowserActuationWorker } from '../nrj8n-browser-actuation-worker';

describe('F60 native scheduler fail-closed admission', () => {
	afterEach(() => vi.unstubAllEnvs());

	it('never claims on a follower, disabled deployment or non-PostgreSQL host', async () => {
		const source = mock<DataSource>({ isInitialized: true, options: { type: 'postgres' } });
		const config = mock<DatabaseConfig>();
		const logger = mock<Logger>();
		vi.stubEnv('NRJ8N_F60_AUTO_DISPATCH', 'true');
		const follower = new Nrj8nBrowserActuationWorker(source, config, mock<InstanceSettings>({ isLeader: false }), logger);
		expect(await follower.runOnce()).toBe(0);
		vi.stubEnv('NRJ8N_F60_AUTO_DISPATCH', 'false');
		const leader = new Nrj8nBrowserActuationWorker(source, config, mock<InstanceSettings>({ isLeader: true }), logger);
		expect(await leader.runOnce()).toBe(0);
		vi.stubEnv('NRJ8N_F60_AUTO_DISPATCH', 'true');
		const sqlite = mock<DataSource>({ isInitialized: true, options: { type: 'sqlite' } });
		expect(await new Nrj8nBrowserActuationWorker(sqlite, config, mock<InstanceSettings>({ isLeader: true }), logger).runOnce()).toBe(0);
		expect(source.createQueryRunner).not.toHaveBeenCalled();
		expect(sqlite.createQueryRunner).not.toHaveBeenCalled();
	});

	it('rejects unavailable native authority without any database lease or retry loop', async () => {
		vi.stubEnv('NRJ8N_F60_AUTO_DISPATCH', 'true');
		vi.stubEnv('NRJ8N_R15_AUTHORITY', '');
		const source = mock<DataSource>({ isInitialized: true, options: { type: 'postgres' } });
		const worker = new Nrj8nBrowserActuationWorker(source, mock<DatabaseConfig>(), mock<InstanceSettings>({ isLeader: true }), mock<Logger>());
		await expect(worker.runOnce()).rejects.toThrow();
		await expect(worker.runOnce()).rejects.toThrow();
		expect(source.createQueryRunner).not.toHaveBeenCalled();
	});
});
