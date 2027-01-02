import { createHash } from 'node:crypto';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	validateRedisQuotaRuntimeReceipt,
	type RedisQuotaRuntimeReceipt,
} from './r03-f58-redis-governor';

/** Receipt projection is operator-global because one quota group intentionally
 * spans tenants. Do not expose this table through tenant-scoped APIs. The records
 * contain only opaque HMAC identity, random permit id and measured transitions.
 * The supplied executor must be the actual PostgreSQL transaction. */
export async function projectRedisQuotaReceipts(
	db: SqlQueryExecutor,
	modeMarker: string,
	receipts: readonly RedisQuotaRuntimeReceipt[],
) {
	if (!/^[a-f0-9]{64}$/.test(modeMarker) || !receipts.length || receipts.length > 100)
		throw new Error('Invalid quota receipt batch.');
	const mode = qualifyNrj8nTable(db, 'nrj8n_f58_runtime_mode');
	const authority = await db.query<{ mode: string; redis_marker: string | null }>(
		`SELECT mode,redis_marker FROM ${mode} WHERE singleton=1 FOR SHARE`,
	);
	if (authority.rows[0]?.mode !== 'redis' || authority.rows[0]?.redis_marker !== modeMarker)
		throw new Error('Quota receipt authority mismatch.');
	const values = receipts.map((raw) => {
		const receipt = validateRedisQuotaRuntimeReceipt(raw);
		return {
			stream_id: receipt.streamId,
			receipt_json: receipt,
			checksum: createHash('sha256')
				.update(canonicalNrj8nJson({ modeMarker, receipt }))
				.digest('hex'),
		};
	});
	const ids = values.map((v) => v.stream_id);
	if (new Set(ids).size !== ids.length) throw new Error('Duplicate quota receipt in batch.');
	const table = qualifyNrj8nTable(db, 'nrj8n_f58_runtime_receipts');
	const inserted = await db.query(
		`INSERT INTO ${table}(mode_marker,stream_id,receipt_json,checksum)
		 SELECT $1, x.stream_id,x.receipt_json,x.checksum
		 FROM jsonb_to_recordset($2::jsonb) AS x(stream_id TEXT,receipt_json JSONB,checksum TEXT)
		 ON CONFLICT(mode_marker,stream_id) DO NOTHING RETURNING stream_id`,
		[modeMarker, canonicalNrj8nJson(values)],
	);
	const stored = await db.query<{ stream_id: string; checksum: string; receipt_json: unknown }>(
		`SELECT stream_id,checksum,receipt_json FROM ${table} WHERE mode_marker=$1 AND stream_id=ANY($2::text[])`,
		[modeMarker, ids],
	);
	const expected = new Map(values.map((v) => [v.stream_id, v]));
	if (
		stored.rowCount !== values.length ||
		stored.rows.some((row) => {
			const original = expected.get(row.stream_id);
			return (
				!original ||
				original.checksum !== row.checksum ||
				createHash('sha256')
					.update(canonicalNrj8nJson({ modeMarker, receipt: row.receipt_json }))
					.digest('hex') !== row.checksum
			);
		})
	)
		throw new Error('Quota receipt projection conflict.');
	return { inserted: inserted.rowCount, verified: stored.rowCount };
}
