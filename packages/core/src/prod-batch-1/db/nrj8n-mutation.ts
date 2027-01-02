import { createHash, randomUUID } from 'node:crypto';

import {
	createNrj8nQueryExecutor,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
	type StructuredTypeOrmQueryRunner,
} from './postgres-repository';

export type Nrj8nJson =
	| null
	| boolean
	| number
	| string
	| Nrj8nJson[]
	| { [key: string]: Nrj8nJson };

export class Nrj8nIdempotencyConflict extends Error {
	readonly statusCode = 409;
	readonly code = 'IDEMPOTENCY_PAYLOAD_CONFLICT';

	constructor() {
		super('The idempotency key was already used for another request payload.');
		this.name = 'Nrj8nIdempotencyConflict';
	}
}

/** Version-stable serialization: JSON primitives only, sorted UTF-16 keys. */
export function canonicalNrj8nJson(value: unknown): string {
	if (value === null || typeof value === 'boolean' || typeof value === 'string') {
		return JSON.stringify(value);
	}
	if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
	if (Array.isArray(value)) {
		const items: string[] = [];
		for (let i = 0; i < value.length; i += 1) {
			if (!Object.hasOwn(value, i))
				throw new TypeError('Sparse arrays are not valid JSON payloads.');
			items.push(canonicalNrj8nJson(value[i]));
		}
		return `[${items.join(',')}]`;
	}
	if (
		value &&
		typeof value === 'object' &&
		(Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
	) {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${canonicalNrj8nJson(record[key])}`)
			.join(',')}}`;
	}
	throw new TypeError('Only finite, serializable JSON values are supported.');
}

function checkedJson(value: unknown): string {
	const json = canonicalNrj8nJson(value);
	if (Buffer.byteLength(json, 'utf8') > 1_048_576) {
		throw new RangeError('NRJ8N request/result exceeds the 1 MiB persistence limit.');
	}
	return json;
}

function digest(json: string): string {
	return createHash('sha256').update(json, 'utf8').digest('hex');
}

function validateKey(value: string, name: string, maximum = 255): void {
	if (!value.trim() || Buffer.byteLength(value, 'utf8') > maximum || value.includes('\0')) {
		throw new RangeError(`Invalid NRJ8N ${name}.`);
	}
}

export interface Nrj8nTransactionQueryRunner extends StructuredTypeOrmQueryRunner {
	connect(): Promise<unknown>;
	startTransaction(isolationLevel?: 'READ COMMITTED'): Promise<void>;
	commitTransaction(): Promise<void>;
	rollbackTransaction(): Promise<void>;
	release(): Promise<void>;
}

interface MutationScope {
	tenantId: string;
	actorId: string;
	operation: string;
	idempotencyKey: string;
	request: Nrj8nJson;
}

export interface MutationResult<T extends Nrj8nJson> {
	result: T;
	deduplicated: boolean;
}

/** Feature services pass trusted identities and perform DB-only work. External
 * side effects belong to the outbox, never the callback. */
export class Nrj8nMutationCoordinator {
	private readonly createRunner?: () => Nrj8nTransactionQueryRunner;
	private readonly runInTransaction?: <T>(work: (db: SqlQueryExecutor) => Promise<T>) => Promise<T>;
	private readonly tablePrefix: string;

	constructor(
		options: { databaseType: string; tablePrefix?: string } & (
			| { createRunner: () => Nrj8nTransactionQueryRunner; runInTransaction?: never }
			| {
					createRunner?: never;
					runInTransaction: <T>(work: (db: SqlQueryExecutor) => Promise<T>) => Promise<T>;
			  }
		),
	) {
		if (options.databaseType !== 'postgres') {
			throw new Error('NRJ8N transactional mutations require PostgreSQL.');
		}
		this.createRunner = options.createRunner;
		this.runInTransaction = options.runInTransaction;
		this.tablePrefix = options.tablePrefix ?? '';
	}

	async execute<T extends Nrj8nJson>(
		scope: MutationScope,
		databaseWork: (db: SqlQueryExecutor) => Promise<T>,
	): Promise<MutationResult<T>> {
		validateKey(scope.tenantId, 'tenant');
		validateKey(scope.actorId, 'actor');
		validateKey(scope.operation, 'operation', 128);
		validateKey(scope.idempotencyKey, 'idempotency key');
		const checksum = digest(checkedJson(scope.request));
		const keys = [scope.tenantId, scope.actorId, scope.operation, scope.idempotencyKey];
		const perform = async (db: SqlQueryExecutor): Promise<MutationResult<T>> => {
			const table = qualifyNrj8nTable(db, 'nrj8n_idempotency_results');
			const reservation = await db.query(
				`INSERT INTO ${table} (tenant_id, actor_id, operation, idempotency_key, request_checksum)
				 VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (tenant_id, actor_id, operation, idempotency_key) DO NOTHING
				 RETURNING idempotency_key`,
				[...keys, checksum],
			);
			let answer: MutationResult<T>;
			if (reservation.rowCount === 0) {
				const previous = await db.query<{
					request_checksum: string;
					result_text: string | null;
					completed_at: string | Date | null;
				}>(
					`SELECT request_checksum, result_json::text AS result_text, completed_at
					 FROM ${table}
					 WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND idempotency_key=$4`,
					keys,
				);
				const record = previous.rows[0];
				if (!record) throw new Error('Idempotency reservation disappeared.');
				if (record.request_checksum !== checksum) throw new Nrj8nIdempotencyConflict();
				if (record.completed_at === null || typeof record.result_text !== 'string') {
					throw new Error('Incomplete idempotency record; refusing to re-execute.');
				}
				answer = { result: JSON.parse(record.result_text) as T, deduplicated: true };
			} else if (reservation.rowCount === 1) {
				const result = await databaseWork(db);
				const stored = await db.query(
					`UPDATE ${table} SET result_json=$6::jsonb, completed_at=clock_timestamp()
					 WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND idempotency_key=$4
						AND request_checksum=$5 AND completed_at IS NULL
					 RETURNING idempotency_key`,
					[...keys, checksum, checkedJson(result)],
				);
				if (stored.rowCount !== 1) throw new Error('Idempotency completion conflict.');
				answer = { result, deduplicated: false };
			} else {
				throw new Error('Invalid idempotency reservation result.');
			}
			return answer;
		};
		// Native repository hosts can supply their existing, real transaction runner.
		// The callback remains identical: one reservation and one atomic result.
		if (this.runInTransaction) return await this.runInTransaction(perform);
		if (!this.createRunner) throw new Error('NRJ8N transaction runner unavailable.');
		const runner = this.createRunner();
		let started = false;
		try {
			await runner.connect();
			await runner.startTransaction('READ COMMITTED');
			started = true;
			const answer = await perform(createNrj8nQueryExecutor(runner, this.tablePrefix));
			await runner.commitTransaction();
			started = false;
			return answer;
		} catch (caught) {
			if (started) await runner.rollbackTransaction();
			throw caught;
		} finally {
			await runner.release();
		}
	}
}

export interface Nrj8nOutboxEvent {
	id: string;
	eventKey: string;
	tenantId: string;
	topic: string;
	payload: Nrj8nJson;
	attempts: number;
	leaseId: string;
}

interface OutboxRow extends Record<string, unknown> {
	id: string;
	event_key: string;
	tenant_id: string;
	topic: string;
	payload_text: string;
	attempts: number;
	lease_id: string;
}

/** Transactional outbox persistence and bounded worker leases. Delivery is at
 * least once; the provider must deduplicate using eventKey. */
export class PostgresNrj8nOutbox {
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor) {
		this.db = db;
	}

	async enqueue(event: {
		tenantId: string;
		eventKey: string;
		topic: string;
		payload: Nrj8nJson;
	}): Promise<string> {
		validateKey(event.tenantId, 'tenant');
		validateKey(event.eventKey, 'event key');
		validateKey(event.topic, 'topic');
		const payload = checkedJson(event.payload);
		const checksum = digest(checkedJson({ topic: event.topic, payload: event.payload }));
		const table = qualifyNrj8nTable(this.db, 'nrj8n_mutation_outbox');
		const id = randomUUID();
		const inserted = await this.db.query<{ id: string }>(
			`INSERT INTO ${table} (id, tenant_id, event_key, topic, payload_json, payload_checksum)
			 VALUES ($1, $2, $3, $4, $5::jsonb, $6)
			 ON CONFLICT (tenant_id, event_key) DO NOTHING RETURNING id`,
			[id, event.tenantId, event.eventKey, event.topic, payload, checksum],
		);
		if (inserted.rows[0]) return inserted.rows[0].id;
		const existing = await this.db.query<{ id: string; payload_checksum: string }>(
			`SELECT id, payload_checksum FROM ${table} WHERE tenant_id=$1 AND event_key=$2`,
			[event.tenantId, event.eventKey],
		);
		if (!existing.rows[0] || existing.rows[0].payload_checksum !== checksum) {
			throw new Nrj8nIdempotencyConflict();
		}
		return existing.rows[0].id;
	}

	async claim(
		tenantId: string,
		limit = 10,
		leaseSeconds = 30,
		topic?: string,
	): Promise<Nrj8nOutboxEvent[]> {
		validateKey(tenantId, 'tenant');
		if (topic !== undefined) validateKey(topic, 'topic');
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(leaseSeconds) ||
			leaseSeconds < 1 ||
			leaseSeconds > 300
		)
			throw new RangeError('Invalid outbox lease bounds.');
		const leaseId = randomUUID();
		const table = qualifyNrj8nTable(this.db, 'nrj8n_mutation_outbox');
		const topicCondition = topic === undefined ? '' : 'AND topic=$5';
		const params = [tenantId, limit, leaseId, leaseSeconds];
		const queryParams = topic === undefined ? params : [...params, topic];
		const res = await this.db.query<OutboxRow>(
			`WITH next AS (
				SELECT id FROM ${table}
				WHERE tenant_id=$1 AND delivered_at IS NULL AND available_at <= clock_timestamp()
					AND (lease_until IS NULL OR lease_until <= clock_timestamp())
					${topicCondition}
				ORDER BY created_at, id
				LIMIT $2 FOR UPDATE SKIP LOCKED
			 )
			 UPDATE ${table} AS event
			 SET lease_id=$3, lease_until=clock_timestamp()+($4::integer * interval '1 second'),
				attempts=attempts+1
			 FROM next WHERE event.id=next.id
			 RETURNING event.id, event.event_key, event.tenant_id, event.topic,
				event.payload_json::text AS payload_text, event.attempts, event.lease_id`,
			queryParams,
		);
		return res.rows.map((row) => ({
			id: row.id,
			eventKey: row.event_key,
			tenantId: row.tenant_id,
			topic: row.topic,
			payload: JSON.parse(row.payload_text) as Nrj8nJson,
			attempts: row.attempts,
			leaseId: row.lease_id,
		}));
	}

	async complete(tenantId: string, id: string, leaseId: string): Promise<boolean> {
		const table = qualifyNrj8nTable(this.db, 'nrj8n_mutation_outbox');
		const res = await this.db.query(
			`UPDATE ${table} SET delivered_at=clock_timestamp(), lease_id=NULL, lease_until=NULL
			 WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND delivered_at IS NULL
				AND lease_until > clock_timestamp() RETURNING id`,
			[tenantId, id, leaseId],
		);
		return res.rowCount === 1;
	}

	async retry(
		tenantId: string,
		id: string,
		leaseId: string,
		delaySeconds: number,
	): Promise<boolean> {
		if (!Number.isSafeInteger(delaySeconds) || delaySeconds < 1 || delaySeconds > 3600) {
			throw new RangeError('Invalid outbox retry delay.');
		}
		const table = qualifyNrj8nTable(this.db, 'nrj8n_mutation_outbox');
		const res = await this.db.query(
			`UPDATE ${table} SET available_at=clock_timestamp()+($4::integer * interval '1 second'),
				 lease_id=NULL, lease_until=NULL
			 WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND delivered_at IS NULL
				AND lease_until > clock_timestamp() RETURNING id`,
			[tenantId, id, leaseId, delaySeconds],
		);
		return res.rowCount === 1;
	}
}
