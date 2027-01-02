import { describe, expect, it } from 'vitest';
import { knownConnector, parseConnectorHealth } from './nrj8n-connector-health.api';
describe('F49 native canvas connector evidence', () => {
	it('recognizes only known native node types and exact signed-health scope', () => {
		expect(knownConnector('n8n-nodes-base.slack')).toBe('slack');
		expect(knownConnector('n8n-nodes-base.googleSheetsTrigger')).toBe('google-sheets');
		expect(knownConnector('external.slack')).toBeUndefined();
		expect(knownConnector('n8n-nodes-base.constructor')).toBeUndefined();
		const value = {
			connectorId: 'slack',
			connectionRef: 'slack:credential',
			health: 'rate-limited',
			passRate: 1,
			observedAtMs: 123,
			rateLimit: { remaining: 0, limit: 5, resetAtMs: 456 },
		};
		expect(parseConnectorHealth(value, 'slack', 'slack:credential')).toEqual(value);
		expect(() => parseConnectorHealth(value, 'slack', 'slack:other')).toThrow();
		expect(() =>
			parseConnectorHealth({ ...value, health: 'fake-healthy' }, 'slack', 'slack:credential'),
		).toThrow();
		expect(() =>
			parseConnectorHealth(
				{ ...value, rateLimit: { remaining: 6, limit: 5, resetAtMs: 456 } },
				'slack',
				'slack:credential',
			),
		).toThrow();
	});
});
