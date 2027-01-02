import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nCausalCollaboration1796655486722 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const docs = escape.tableName('nrj8n_collab_crdt_snapshots_f22'),
			clients = escape.tableName('nrj8n_collab_clients_f22'),
			ops = escape.tableName('nrj8n_collab_operations_f22');
		await runQuery(`CREATE TABLE ${docs}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('active','readonly','archived')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			document_id TEXT GENERATED ALWAYS AS (payload_json->>'documentId') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),UNIQUE(tenant_id,document_id),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['documentId','state','stateDigest'] AND
				payload_json->>'stateDigest'=audit_checksum AND jsonb_typeof(payload_json->'state'->'vector')='object' AND jsonb_typeof(payload_json->'state'->'registers')='array')
		)`);
		await runQuery(`CREATE TABLE ${clients}(
			tenant_id TEXT NOT NULL,snapshot_id TEXT NOT NULL,client_id TEXT NOT NULL,actor_id TEXT NOT NULL,
			cursor_json JSONB,expires_at TIMESTAMPTZ NOT NULL,PRIMARY KEY(tenant_id,snapshot_id,client_id),
			UNIQUE(tenant_id,snapshot_id,client_id,actor_id),FOREIGN KEY(tenant_id,snapshot_id) REFERENCES ${docs}(tenant_id,id) ON DELETE RESTRICT
		)`);
		await runQuery(`CREATE TABLE ${ops}(
			tenant_id TEXT NOT NULL,snapshot_id TEXT NOT NULL,client_id TEXT NOT NULL,actor_id TEXT NOT NULL,seq INTEGER NOT NULL CHECK(seq>0),
			revision INTEGER NOT NULL CHECK(revision>1),operation_json JSONB NOT NULL,operation_digest CHAR(64) NOT NULL CHECK(operation_digest~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,snapshot_id,client_id,seq),UNIQUE(tenant_id,snapshot_id,revision),
			FOREIGN KEY(tenant_id,snapshot_id,client_id,actor_id) REFERENCES ${clients}(tenant_id,snapshot_id,client_id,actor_id) ON DELETE RESTRICT,
			CHECK(jsonb_typeof(operation_json)='object' AND operation_json ?& ARRAY['clientId','seq','deps','nodeId','field','kind','value'] AND
				operation_json->>'clientId'=client_id AND (operation_json->>'seq')::integer=seq)
		)`);
		const guard = escape.functionName('nrj8n_f22_operation_immutable');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Causal operation journal is immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f22_operation_guard')} BEFORE UPDATE OR DELETE ON ${ops}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
		const docGuard = escape.functionName('nrj8n_f22_document_guard');
		await runQuery(`CREATE FUNCTION ${docGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Causal document history cannot be deleted'; END IF;
				IF OLD.status='archived' OR NEW.version<>OLD.version+1 OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key
					OR NEW.payload_json->>'documentId' IS DISTINCT FROM OLD.payload_json->>'documentId' THEN RAISE EXCEPTION 'Invalid document transition'; END IF;
				IF NEW.payload_json IS DISTINCT FROM OLD.payload_json AND (OLD.status<>'active' OR NEW.status<>'active' OR NOT EXISTS(
					SELECT 1 FROM ${ops} op WHERE op.tenant_id=NEW.tenant_id AND op.snapshot_id=NEW.id AND op.revision=NEW.version))
				THEN RAISE EXCEPTION 'Document changes require matching durable operation'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f22_document_transition')} BEFORE UPDATE OR DELETE ON ${docs}
			FOR EACH ROW EXECUTE FUNCTION ${docGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const docs = escape.tableName('nrj8n_collab_crdt_snapshots_f22'),
			clients = escape.tableName('nrj8n_collab_clients_f22'),
			ops = escape.tableName('nrj8n_collab_operations_f22');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${docs}) OR EXISTS(SELECT 1 FROM ${ops}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('CRDT rollback blocked: preserve causal document history.');
		await runQuery(`DROP TABLE ${ops}`);
		await runQuery(`DROP TABLE ${clients}`);
		await runQuery(`DROP TABLE ${docs}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f22_operation_immutable')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f22_document_guard')}()`);
	}
}
