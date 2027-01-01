import {
	createCipheriv,
	createDecipheriv,
	createHmac,
	randomBytes,
	randomUUID,
	timingSafeEqual,
} from 'node:crypto';
import { closeSync, existsSync, lstatSync, openSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import {
	canonicalDesktopJson,
	desktopDeltaDigest,
	parseDesktopBatch,
	parseDesktopDelta,
	parseDesktopReceipt,
	validDesktopId,
	DESKTOP_DOCUMENT_BYTES,
	DESKTOP_DELTA_BYTES,
	DESKTOP_DELTA_LIMIT,
} from '../../../../packages/core/src/prod-batch-8/features/r03-f39-desktop-protocol.ts';

function requireId(value) {
	if (!validDesktopId(value)) throw new TypeError('Invalid local desktop identity.');
}
function keyFor(key, purpose) {
	if (!Buffer.isBuffer(key) || key.length !== 32)
		throw new TypeError('Desktop encryption requires 32 bytes from a trusted local vault.');
	return createHmac('sha256', key).update(`nrj8n-desktop-v1:${purpose}`).digest();
}
function aad(profileId, delta) {
	return Buffer.from(
		canonicalDesktopJson([
			profileId,
			delta.deviceId,
			delta.documentId,
			delta.opId,
			delta.seq,
			delta.baseRevision,
			delta.kind,
		]),
		'utf8',
	);
}
function seal(key, profileId, delta, document) {
	const json = canonicalDesktopJson(document);
	if (Buffer.byteLength(json, 'utf8') > DESKTOP_DOCUMENT_BYTES)
		throw new RangeError('Desktop document exceeds 256 KiB.');
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(aad(profileId, delta));
	const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
	return {
		alg: 'AES-256-GCM',
		iv: iv.toString('base64'),
		tag: cipher.getAuthTag().toString('base64'),
		ciphertext: ciphertext.toString('base64'),
	};
}
function open(key, profileId, delta) {
	if (delta.kind === 'delete') return null;
	const blob = delta.body;
	const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'));
	decipher.setAAD(aad(profileId, delta));
	decipher.setAuthTag(Buffer.from(blob.tag, 'base64'));
	return JSON.parse(
		Buffer.concat([
			decipher.update(Buffer.from(blob.ciphertext, 'base64')),
			decipher.final(),
		]).toString('utf8'),
	);
}

/**
 * Real local SQLite store. No network or sign-in dependency. Payloads are AES-GCM
 * encrypted at record level; this is not full SQLCipher metadata encryption.
 * The native shell must supply a trusted 32-byte OS-vault key and private app-data path,
 * and exclusively invoke receipts from its authenticated pinned transport.
 */
export class DesktopOfflineStore {
	#db;
	#key;
	#profileId;
	#deviceId;
	constructor({ filename, profileId, deviceId, key }) {
		requireId(profileId);
		requireId(deviceId);
		this.#key = keyFor(key, 'payload');
		this.#profileId = profileId;
		this.#deviceId = deviceId;
		if (typeof filename !== 'string' || !filename.trim() || filename === ':memory:')
			throw new TypeError('A persistent private desktop store path is required.');
		if (!existsSync(filename)) {
			try {
				closeSync(openSync(filename, 'wx', 0o600));
			} catch (error) {
				if (error?.code !== 'EEXIST') throw error;
			}
		}
		if (!lstatSync(filename).isFile() || lstatSync(filename).isSymbolicLink())
			throw new Error('Desktop store must be a regular file.');
		this.#db = new DatabaseSync(filename);
		try {
			this.#db.exec(`
				PRAGMA journal_mode=WAL;
				PRAGMA synchronous=FULL;
				PRAGMA foreign_keys=ON;
				PRAGMA busy_timeout=5000;
				CREATE TABLE IF NOT EXISTS settings (
					id INTEGER PRIMARY KEY CHECK(id=1),profile_id TEXT NOT NULL,device_id TEXT NOT NULL,key_check TEXT NOT NULL,
					air_gapped INTEGER NOT NULL DEFAULT 1 CHECK(air_gapped IN(0,1)),
					last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq>=0),
					ack_seq INTEGER NOT NULL DEFAULT 0 CHECK(ack_seq>=0 AND ack_seq<=last_seq)
				);
				CREATE TABLE IF NOT EXISTS journal (
					seq INTEGER PRIMARY KEY,op_id TEXT UNIQUE NOT NULL,document_id TEXT NOT NULL,
					delta_json TEXT NOT NULL,local_revision INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','accepted','conflict','resolved')),
					receipt_json TEXT,resolves_through INTEGER,
					CHECK((state='pending')=(receipt_json IS NULL))
				);
				CREATE TABLE IF NOT EXISTS documents (
					id TEXT PRIMARY KEY,local_revision INTEGER NOT NULL, predicted_revision INTEGER NOT NULL,
					remote_revision INTEGER NOT NULL DEFAULT 0,conflict_server_revision INTEGER,
					current_seq INTEGER REFERENCES journal(seq),current_delta_json TEXT NOT NULL,deleted INTEGER NOT NULL CHECK(deleted IN(0,1))
				);
				CREATE INDEX IF NOT EXISTS journal_document_state ON journal(document_id,state,seq);
			`);
			const check = createHmac('sha256', keyFor(key, 'check'))
				.update(canonicalDesktopJson([profileId, deviceId]))
				.digest('hex');
			this.#transaction(() => {
				this.#db
					.prepare(
						'INSERT INTO settings(id,profile_id,device_id,key_check) VALUES(1,?,?,?) ON CONFLICT(id) DO NOTHING',
					)
					.run(profileId, deviceId, check);
				const current = this.#settings();
				if (
					current.profile_id !== profileId ||
					current.device_id !== deviceId ||
					typeof current.key_check !== 'string' ||
					current.key_check.length !== 64 ||
					!timingSafeEqual(Buffer.from(current.key_check, 'hex'), Buffer.from(check, 'hex'))
				) {
					throw new Error('Desktop profile or vault key does not match existing store.');
				}
			});
		} catch (error) {
			this.#db.close();
			this.#key.fill(0);
			throw error;
		}
	}
	#settings() {
		return this.#db.prepare('SELECT * FROM settings WHERE id=1').get();
	}
	#transaction(work) {
		this.#db.exec('BEGIN IMMEDIATE');
		try {
			const result = work();
			this.#db.exec('COMMIT');
			return result;
		} catch (error) {
			this.#db.exec('ROLLBACK');
			throw error;
		}
	}
	setAirGapped(enabled) {
		if (typeof enabled !== 'boolean') throw new TypeError('Air-gap mode must be boolean.');
		this.#db.prepare('UPDATE settings SET air_gapped=? WHERE id=1').run(enabled ? 1 : 0);
	}
	get state() {
		const settings = this.#settings();
		return {
			deviceId: this.#deviceId,
			airGapped: settings.air_gapped === 1,
			lastSeq: settings.last_seq,
			ackSeq: settings.ack_seq,
			pendingCount: this.#db
				.prepare("SELECT count(*) AS count FROM journal WHERE state='pending'")
				.get().count,
			conflictCount: this.#db
				.prepare("SELECT count(*) AS count FROM journal WHERE state='conflict'")
				.get().count,
		};
	}
	#getRow(id) {
		return this.#db.prepare('SELECT * FROM documents WHERE id=?').get(id);
	}

	get(id) {
		requireId(id);
		const row = this.#getRow(id);
		if (!row || row.deleted === 1) return null;
		return {
			id,
			revision: row.local_revision,
			document: open(
				this.#key,
				this.#profileId,
				parseDesktopDelta(JSON.parse(row.current_delta_json)),
			),
			predictedRemoteRevision: row.predicted_revision,
		};
	}
	list() {
		return this.#db
			.prepare(
				'SELECT id,local_revision,remote_revision,conflict_server_revision FROM documents WHERE deleted=0 ORDER BY id',
			)
			.all()
			.map((row) => ({
				id: row.id,
				revision: row.local_revision,
				remoteRevision: row.remote_revision,
				conflictServerRevision: row.conflict_server_revision,
			}));
	}
	#write(id, expectedRevision, document, kind, baseOverride, resolvesThrough) {
		requireId(id);
		if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0)
			throw new TypeError('Invalid local revision.');
		if (kind === 'put' && (!document || typeof document !== 'object' || Array.isArray(document)))
			throw new TypeError('Workflow document must be a JSON object.');
		const prior = this.#getRow(id);
		if ((prior?.local_revision ?? 0) !== expectedRevision)
			throw new Error('Local document revision conflict.');
		if (kind === 'delete' && (!prior || (prior.deleted === 1 && baseOverride === undefined)))
			throw new Error('Local document not found.');
		const settings = this.#settings(),
			seq = settings.last_seq + 1,
			rev = expectedRevision + 1;
		const baseRevision = baseOverride ?? prior?.predicted_revision ?? 0;
		const core = {
			deviceId: this.#deviceId,
			seq,
			opId: randomUUID(),
			documentId: id,
			baseRevision,
			kind,
			body: null,
		};
		if (kind === 'put') core.body = seal(this.#key, this.#profileId, core, document);
		const delta = parseDesktopDelta({ ...core, digest: desktopDeltaDigest(core) });
		this.#db
			.prepare(
				"INSERT INTO journal(seq,op_id,document_id,delta_json,local_revision,state,resolves_through) VALUES(?,?,?,?,?,'pending',?)",
			)
			.run(seq, delta.opId, id, canonicalDesktopJson(delta), rev, resolvesThrough ?? null);
		this.#db
			.prepare(`INSERT INTO documents(id,local_revision,predicted_revision,remote_revision,current_seq,current_delta_json,deleted)
			VALUES(?,?,?,0,?,?,?) ON CONFLICT(id) DO UPDATE SET local_revision=excluded.local_revision,predicted_revision=excluded.predicted_revision,
			current_seq=excluded.current_seq,current_delta_json=excluded.current_delta_json,deleted=excluded.deleted`)
			.run(id, rev, baseRevision + 1, seq, canonicalDesktopJson(delta), kind === 'delete' ? 1 : 0);
		this.#db.prepare('UPDATE settings SET last_seq=? WHERE id=1').run(seq);
		return { id, revision: rev, seq };
	}
	put(id, expectedRevision, document) {
		return this.#transaction(() => this.#write(id, expectedRevision, document, 'put'));
	}
	delete(id, expectedRevision) {
		return this.#transaction(() => this.#write(id, expectedRevision, null, 'delete'));
	}
	createUploadBatch(limit = DESKTOP_DELTA_LIMIT) {
		const s = this.#settings();
		if (s.air_gapped === 1) throw new Error('Air-gapped local mode forbids synchronization.');
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > DESKTOP_DELTA_LIMIT)
			throw new RangeError('Invalid batch size.');
		const pending = this.#db
			.prepare(
				"SELECT delta_json FROM journal WHERE seq>? AND state='pending' ORDER BY seq LIMIT ?",
			)
			.all(s.ack_seq, limit);
		const batch = [];
		let bytes = 2;
		for (const row of pending) {
			const delta = parseDesktopDelta(JSON.parse(row.delta_json));
			const size = Buffer.byteLength(canonicalDesktopJson(delta), 'utf8') + 1;
			if (bytes + size > DESKTOP_DELTA_BYTES) break;
			batch.push(delta);
			bytes += size;
		}
		if (batch.length === 0) return [];
		if (batch[0].seq !== s.ack_seq + 1) throw new Error('Local journal sequence gap.');
		return parseDesktopBatch(this.#deviceId, batch);
	}
	/** Only trusted authenticated transport may call this, never renderer-provided claims. */
	applyReceipts(receipts) {
		if (!Array.isArray(receipts) || receipts.length < 1 || receipts.length > DESKTOP_DELTA_LIMIT)
			throw new TypeError('Invalid receipt batch.');
		return this.#transaction(() => {
			const s = this.#settings();
			if (s.air_gapped === 1) throw new Error('Air-gapped local mode forbids synchronization.');
			let cursor = s.ack_seq;
			for (const raw of receipts) {
				if (!raw || !Number.isSafeInteger(raw.seq) || raw.seq < 1)
					throw new Error('Invalid receipt sequence.');
				const journal = this.#db.prepare('SELECT * FROM journal WHERE seq=?').get(raw.seq);
				if (!journal) throw new Error('Unknown local receipt sequence.');
				const delta = parseDesktopDelta(JSON.parse(journal.delta_json));
				const receipt = parseDesktopReceipt(raw, delta);
				const json = canonicalDesktopJson(receipt);
				if (receipt.seq <= cursor) {
					if (journal.receipt_json !== json)
						throw new Error('Changed receipt for processed desktop operation.');
					continue;
				}
				if (receipt.seq !== cursor + 1 || journal.state !== 'pending')
					throw new Error('Non-contiguous desktop receipt sequence.');
				this.#db
					.prepare('UPDATE journal SET state=?,receipt_json=? WHERE seq=?')
					.run(receipt.status, json, receipt.seq);
				if (receipt.status === 'accepted') {
					this.#db
						.prepare('UPDATE documents SET remote_revision=? WHERE id=?')
						.run(receipt.serverRevision, delta.documentId);
					if (journal.resolves_through !== null) {
						this.#db
							.prepare(
								"UPDATE journal SET state='resolved' WHERE document_id=? AND state='conflict' AND seq<=?",
							)
							.run(delta.documentId, journal.resolves_through);
						const remaining = this.#db
							.prepare(
								"SELECT count(*) AS count FROM journal WHERE document_id=? AND state='conflict'",
							)
							.get(delta.documentId);
						if (remaining.count === 0)
							this.#db
								.prepare('UPDATE documents SET conflict_server_revision=NULL WHERE id=?')
								.run(delta.documentId);
					}
				} else {
					this.#db
						.prepare('UPDATE documents SET conflict_server_revision=? WHERE id=?')
						.run(receipt.serverRevision, delta.documentId);
				}
				cursor = receipt.seq;
			}
			this.#db.prepare('UPDATE settings SET ack_seq=? WHERE id=1').run(cursor);
			return { ackSeq: cursor, conflictCount: this.state.conflictCount };
		});
	}
	listConflicts() {
		return this.#db
			.prepare(
				"SELECT delta_json,receipt_json,local_revision FROM journal WHERE state='conflict' ORDER BY seq",
			)
			.all()
			.map((row) => {
				const delta = parseDesktopDelta(JSON.parse(row.delta_json));
				return {
					delta,
					receipt: parseDesktopReceipt(JSON.parse(row.receipt_json), delta),
					localRevision: row.local_revision,
					localDocument: open(this.#key, this.#profileId, delta),
				};
			});
	}
	/** Explicit keep-local resolution, only after all prior operations for this
	 * document have server receipts. Old conflicts are retained until the rebase is accepted. */
	rebaseLocal(id, expectedRevision, confirmedServerRevision) {
		requireId(id);
		return this.#transaction(() => {
			const row = this.#getRow(id);
			if (
				!row ||
				row.local_revision !== expectedRevision ||
				row.conflict_server_revision !== confirmedServerRevision ||
				!Number.isSafeInteger(confirmedServerRevision) ||
				confirmedServerRevision < 0
			)
				throw new Error('Conflict resolution is stale.');
			if (
				this.#db
					.prepare("SELECT count(*) AS count FROM journal WHERE document_id=? AND state='pending'")
					.get(id).count > 0
			) {
				throw new Error('Synchronize pending document operations before conflict resolution.');
			}
			const conflicts = this.#db
				.prepare("SELECT max(seq) AS last FROM journal WHERE document_id=? AND state='conflict'")
				.get(id);
			if (conflicts.last === null) throw new Error('No unresolved conflict.');
			const current = parseDesktopDelta(JSON.parse(row.current_delta_json));
			const document = open(this.#key, this.#profileId, current);
			return this.#write(
				id,
				expectedRevision,
				document,
				current.kind,
				confirmedServerRevision,
				conflicts.last,
			);
		});
	}
	/** Pull a real accepted snapshot through the trusted authenticated transport.
	 * No pending/conflicting local edits are overwritten. A shared profile/vault
	 * key is required; failed decryption leaves current state unchanged. */
	importRemoteSnapshot(snapshot, expectedLocalRevision) {
		if (
			!snapshot ||
			!Number.isSafeInteger(snapshot.revision) ||
			snapshot.revision < 1 ||
			!validDesktopId(snapshot.documentId) ||
			!Number.isSafeInteger(expectedLocalRevision) ||
			expectedLocalRevision < 0
		)
			throw new Error('Invalid remote snapshot.');
		const delta = parseDesktopDelta(snapshot.delta);
		if (delta.documentId !== snapshot.documentId || delta.baseRevision + 1 !== snapshot.revision)
			throw new Error('Remote snapshot revision mismatch.');
		return this.#transaction(() => {
			const settings = this.#settings();
			if (settings.air_gapped === 1)
				throw new Error('Air-gapped local mode forbids synchronization.');
			const row = this.#getRow(snapshot.documentId);
			if ((row?.local_revision ?? 0) !== expectedLocalRevision)
				throw new Error('Local document revision conflict.');
			const busy = this.#db
				.prepare(
					"SELECT count(*) AS count FROM journal WHERE document_id=? AND state IN('pending','conflict')",
				)
				.get(snapshot.documentId);
			if (busy.count > 0)
				throw new Error('Remote snapshot cannot overwrite pending or conflicted local edits.');
			if (row && snapshot.revision < row.remote_revision)
				throw new Error('Remote snapshot would regress accepted revision.');
			if (row && snapshot.revision === row.remote_revision) {
				const current = parseDesktopDelta(JSON.parse(row.current_delta_json));
				if (current.digest !== delta.digest)
					throw new Error('Remote snapshot changed at same revision.');
				return { id: snapshot.documentId, revision: row.local_revision, imported: false };
			}
			if (delta.kind === 'put') open(this.#key, this.#profileId, delta);
			const revision = expectedLocalRevision + 1;
			this.#db
				.prepare(`INSERT INTO documents(id,local_revision,predicted_revision,remote_revision,current_seq,current_delta_json,deleted)
				VALUES(?,?,?,?,NULL,?,?) ON CONFLICT(id) DO UPDATE SET local_revision=excluded.local_revision,
				predicted_revision=excluded.predicted_revision,remote_revision=excluded.remote_revision,current_seq=NULL,
				current_delta_json=excluded.current_delta_json,deleted=excluded.deleted`)
				.run(
					snapshot.documentId,
					revision,
					snapshot.revision,
					snapshot.revision,
					canonicalDesktopJson(delta),
					delta.kind === 'delete' ? 1 : 0,
				);
			return { id: snapshot.documentId, revision, imported: true };
		});
	}
	close() {
		this.#db.close();
		this.#key.fill(0);
	}
}
