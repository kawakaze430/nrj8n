import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nDesktopSyncStore1796655486739 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const devices = escape.tableName('nrj8n_desktop_sync_state_f39');
		const docs = escape.tableName('nrj8n_desktop_docs_f39');
		const receipts = escape.tableName('nrj8n_desktop_receipts_f39');
		await runQuery(`CREATE TABLE ${devices} (
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			payload JSONB NOT NULL,created_by TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),UNIQUE(tenant_id,id,idempotency_key),
			CHECK(jsonb_typeof(payload)='object' AND payload ?& ARRAY['deviceId','createdBy','protocolVersion','requestDigest','lastSeq',
				'acceptedCount','conflictCount','syncStatus','stateSha256'] AND payload->>'deviceId'=idempotency_key AND payload->>'createdBy'=created_by AND
				(payload->>'protocolVersion')::integer=1 AND payload->>'requestDigest'~'^[a-f0-9]{64}$' AND payload->>'stateSha256'~'^[a-f0-9]{64}$' AND
				(payload->>'lastSeq')::bigint=(payload->>'acceptedCount')::bigint+(payload->>'conflictCount')::bigint AND
				(payload->>'acceptedCount')::bigint>=0 AND (payload->>'conflictCount')::bigint>=0 AND
				((payload->>'syncStatus'='registered' AND (payload->>'lastSeq')::bigint=0) OR
				 (payload->>'syncStatus'='accepted-to-sync-store' AND (payload->>'lastSeq')::bigint>0 AND (payload->>'conflictCount')::bigint=0) OR
				 (payload->>'syncStatus'='conflicts-recorded' AND (payload->>'conflictCount')::bigint>0)) AND
				NOT(payload ?| ARRAY['coldLaunchMs','idleRamMb','slaTargetMet','keychainBacked','tlsPinSha256']))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f39_devices_recent')} ON ${devices}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${docs}(
			tenant_id TEXT NOT NULL,document_id TEXT NOT NULL,revision BIGINT NOT NULL CHECK(revision BETWEEN 0 AND 9007199254740990),
			tombstone BOOLEAN NOT NULL,encrypted_body JSONB,last_op_id TEXT,last_device_id TEXT,updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,document_id),
			CHECK(tombstone=(encrypted_body IS NULL)),
			CHECK(revision>0 OR (tombstone AND last_op_id IS NULL AND last_device_id IS NULL)),
			CHECK(revision=0 OR (last_op_id IS NOT NULL AND last_device_id IS NOT NULL)),
			CHECK(encrypted_body IS NULL OR (jsonb_typeof(encrypted_body)='object' AND encrypted_body ?& ARRAY['alg','iv','tag','ciphertext']
				AND encrypted_body->>'alg'='AES-256-GCM'))
		)`);
		await runQuery(`CREATE TABLE ${receipts}(
			tenant_id TEXT NOT NULL,device_row_id TEXT NOT NULL,device_id TEXT NOT NULL,seq BIGINT NOT NULL CHECK(seq BETWEEN 1 AND 9007199254740990),
			op_id TEXT NOT NULL,document_id TEXT NOT NULL,delta_digest CHAR(64) NOT NULL CHECK(delta_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('accepted','conflict')),server_revision BIGINT NOT NULL CHECK(server_revision BETWEEN 0 AND 9007199254740990),
			delta_json JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,device_row_id,seq),UNIQUE(tenant_id,op_id),
			FOREIGN KEY(tenant_id,device_row_id,device_id) REFERENCES ${devices}(tenant_id,id,idempotency_key) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,document_id) REFERENCES ${docs}(tenant_id,document_id) ON DELETE RESTRICT,
			CHECK(jsonb_typeof(delta_json)='object' AND delta_json ?& ARRAY['deviceId','seq','opId','documentId','baseRevision','kind','body','digest'] AND
				delta_json->>'deviceId'=device_id AND (delta_json->>'seq')::bigint=seq AND delta_json->>'opId'=op_id AND
				delta_json->>'documentId'=document_id AND delta_json->>'digest'=delta_digest AND
				((status='accepted' AND server_revision=(delta_json->>'baseRevision')::bigint+1) OR
				 (status='conflict' AND server_revision<>(delta_json->>'baseRevision')::bigint)))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f39_receipt_document')} ON ${receipts}(tenant_id,document_id,server_revision)`,
		);
		const receiptGuard = escape.functionName('nrj8n_f39_receipt_guard');
		await runQuery(`CREATE FUNCTION ${receiptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Desktop operation receipts are immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f39_receipt_immutable')} BEFORE UPDATE OR DELETE ON ${receipts}
			FOR EACH ROW EXECUTE FUNCTION ${receiptGuard}()`);
		const docGuard = escape.functionName('nrj8n_f39_doc_guard');
		await runQuery(`CREATE FUNCTION ${docGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Desktop document history cannot be deleted'; END IF;
				IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.document_id IS DISTINCT FROM OLD.document_id OR NEW.revision<>OLD.revision+1 THEN
					RAISE EXCEPTION 'Desktop document revision or identity invalid';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f39_doc_immutable')} BEFORE UPDATE OR DELETE ON ${docs}
			FOR EACH ROW EXECUTE FUNCTION ${docGuard}()`);
		const deviceGuard = escape.functionName('nrj8n_f39_device_guard');
		await runQuery(`CREATE FUNCTION ${deviceGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Desktop device history cannot be deleted'; END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.version<>OLD.version+1 OR
					(NEW.payload - ARRAY['lastSeq','acceptedCount','conflictCount','syncStatus','stateSha256','cloudEvent']) IS DISTINCT FROM
					(OLD.payload - ARRAY['lastSeq','acceptedCount','conflictCount','syncStatus','stateSha256','cloudEvent']) OR
					(NEW.payload->>'lastSeq')::bigint<=(OLD.payload->>'lastSeq')::bigint OR
					(NEW.payload->>'acceptedCount')::bigint<(OLD.payload->>'acceptedCount')::bigint OR
					(NEW.payload->>'conflictCount')::bigint<(OLD.payload->>'conflictCount')::bigint THEN
					RAISE EXCEPTION 'Desktop device cursor or identity invalid';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f39_device_immutable')} BEFORE UPDATE OR DELETE ON ${devices}
			FOR EACH ROW EXECUTE FUNCTION ${deviceGuard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const devices = escape.tableName('nrj8n_desktop_sync_state_f39');
		const docs = escape.tableName('nrj8n_desktop_docs_f39');
		const receipts = escape.tableName('nrj8n_desktop_receipts_f39');
		const rows = await runQuery<
			Array<{ has_data: boolean }>
		>(`SELECT EXISTS(SELECT 1 FROM ${devices}) OR
			EXISTS(SELECT 1 FROM ${docs}) OR EXISTS(SELECT 1 FROM ${receipts}) AS has_data`);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error(
				'Desktop sync rollback blocked: preserve device and operation history first.',
			);
		await runQuery(`DROP TABLE ${receipts}`);
		await runQuery(`DROP TABLE ${docs}`);
		await runQuery(`DROP TABLE ${devices}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f39_receipt_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f39_doc_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f39_device_guard')}()`);
	}
}
