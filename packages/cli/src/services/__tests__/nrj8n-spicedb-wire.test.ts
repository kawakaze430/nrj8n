import { buildScopedRebacRequest } from 'n8n-core';

import { deserializeSpiceDbCheck, serializeSpiceDbCheck } from '../nrj8n-spicedb-wire';

describe('SpiceDB API v1 native wire boundary', () => {
	const request = buildScopedRebacRequest(
		{ tenantId: 't', actorId: 'a' },
		{ resourceType: 'workflow', resourceId: 'w', relation: 'read' },
	);
	test('serializes exact CheckPermission protobuf, fully-consistent and scoped', () => {
		expect(serializeSpiceDbCheck(request).toString('hex')).toBe(
			'0a02200112110a08776f726b666c6f77120564412f64771a0472656164220f0a0d0a0475736572120564412f5951',
		);
		expect(() => serializeSpiceDbCheck({ ...request, subjectId: 'foreign/subject' })).toThrow();
		expect(() => serializeSpiceDbCheck({ ...request, resourceId: 'dA.*' })).toThrow();
		expect(() => serializeSpiceDbCheck({ ...request, relation: '*' })).toThrow();
	});
	test('only accepts valid revision and known permission, refuses ambiguity and malformed data', () => {
		const decode = (hex: string) => deserializeSpiceDbCheck(Buffer.from(hex, 'hex'));
		expect(decode('0a030a01741002')).toEqual({ permission: 'HAS_PERMISSION', zedToken: 't' });
		expect(decode('0a030a01741001')).toEqual({ permission: 'NO_PERMISSION', zedToken: 't' });
		expect(decode('0a030a017410031a00')).toEqual({
			permission: 'CONDITIONAL_PERMISSION',
			zedToken: 't',
		});
		expect(decode('0a030a017410022a020801')).toEqual({
			permission: 'NO_PERMISSION',
			zedToken: 't',
		});
		for (const hex of [
			'1002',
			'0a001002',
			'0a030a0174',
			'0a030a017410021001',
			'0a030a01741000',
			'0a030a017410021a00',
			'0a030a01ff1002',
			'0a030a01001002',
			'0aff',
			'0a030a017410ffffffffffffffffffff01',
		]) {
			expect(() => decode(hex), hex).toThrow();
		}
		expect(() => deserializeSpiceDbCheck(Buffer.alloc(16385))).toThrow();
	});
});
