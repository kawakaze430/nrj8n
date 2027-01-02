import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nOfflineEvidence1796655486734 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const devices = escape.tableName('nrj8n_mobile_sync_cursors_f34'),
			receipts = escape.tableName('nrj8n_f34_mutation_receipts'),
			pushes = escape.tableName('nrj8n_f34_push_receipts');
		await runQuery(`CREATE TABLE ${devices}(
			tenant_id TEXT NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,workspace_id TEXT NOT NULL,device_ref TEXT NOT NULL,device_json JSONB NOT NULL,device_digest CHAR(64) NOT NULL CHECK(device_digest~'^[a-f0-9]{64}$'),
			storage_engine TEXT NOT NULL CHECK(storage_engine IN('indexeddb','opfs')),cursor_seq BIGINT NOT NULL CHECK(cursor_seq BETWEEN 0 AND 9007199254740991),version INTEGER NOT NULL CHECK(version>0),
			push_json JSONB,push_digest CHAR(64) CHECK(push_digest~'^[a-f0-9]{64}$'),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,actor_id,workspace_id,device_ref),
			CHECK((device_json->>'tenantId'=tenant_id AND device_json->>'actorId'=actor_id AND device_json->>'workspaceId'=workspace_id AND device_json->>'deviceRef'=device_ref) IS TRUE),
			CHECK((push_json IS NULL)=(push_digest IS NULL)),CHECK(push_json IS NULL OR (push_json->>'tenantId'=tenant_id AND push_json->>'actorId'=actor_id AND push_json->>'workspaceId'=workspace_id AND push_json->>'deviceRef'=device_ref) IS TRUE)
		)`);
		await runQuery(
			`CREATE TABLE ${receipts}(tenant_id TEXT NOT NULL,device_id UUID NOT NULL,sequence BIGINT NOT NULL CHECK(sequence BETWEEN 1 AND 9007199254740991),mutation_id UUID NOT NULL,mutation_digest CHAR(64) NOT NULL CHECK(mutation_digest~'^[a-f0-9]{64}$'),new_revision BIGINT NOT NULL CHECK(new_revision BETWEEN 1 AND 9007199254740991),PRIMARY KEY(tenant_id,device_id,sequence),UNIQUE(tenant_id,device_id,mutation_id),FOREIGN KEY(tenant_id,device_id) REFERENCES ${devices}(tenant_id,id))`,
		);
		await runQuery(
			`CREATE TABLE ${pushes}(tenant_id TEXT NOT NULL,device_id UUID NOT NULL,operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),receipt_json JSONB NOT NULL,PRIMARY KEY(tenant_id,device_id,operation_id),FOREIGN KEY(tenant_id,device_id) REFERENCES ${devices}(tenant_id,id),CHECK((receipt_json->>'tenantId'=tenant_id AND receipt_json->>'deviceId'=device_id::text AND receipt_json->>'operationId'=operation_id AND receipt_json->>'state' IN('accepted','expired')) IS TRUE))`,
		);
		const guard = escape.functionName('nrj8n_f34_device_guard'),
			receiptGuard = escape.functionName('nrj8n_f34_receipt_guard'),
			immutable = escape.functionName('nrj8n_f34_push_immutable');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.id,NEW.actor_id,NEW.workspace_id,NEW.device_ref,NEW.device_json,NEW.device_digest,NEW.storage_engine) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.actor_id,OLD.workspace_id,OLD.device_ref,OLD.device_json,OLD.device_digest,OLD.storage_engine) THEN RAISE EXCEPTION 'Offline device identity immutable'; END IF;
			IF NEW.cursor_seq=OLD.cursor_seq THEN RETURN NEW; END IF;
			IF NEW.cursor_seq=OLD.cursor_seq+1 AND ROW(NEW.push_json,NEW.push_digest) IS NOT DISTINCT FROM ROW(OLD.push_json,OLD.push_digest) AND EXISTS(SELECT 1 FROM ${receipts} WHERE tenant_id=NEW.tenant_id AND device_id=NEW.id AND sequence=NEW.cursor_seq) THEN RETURN NEW; END IF;
			RAISE EXCEPTION 'Offline cursor gap or missing receipt';
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f34_device_cursor')} BEFORE UPDATE OR DELETE ON ${devices} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(`CREATE FUNCTION ${receiptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'Offline receipt immutable'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${devices} WHERE tenant_id=NEW.tenant_id AND id=NEW.device_id AND cursor_seq+1=NEW.sequence) THEN RAISE EXCEPTION 'Offline mutation sequence invalid'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f34_receipt_guard')} BEFORE INSERT OR UPDATE OR DELETE ON ${receipts} FOR EACH ROW EXECUTE FUNCTION ${receiptGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Push acknowledgement immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f34_push_guard')} BEFORE UPDATE OR DELETE ON ${pushes} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const devices = escape.tableName('nrj8n_mobile_sync_cursors_f34'),
			receipts = escape.tableName('nrj8n_f34_mutation_receipts'),
			pushes = escape.tableName('nrj8n_f34_push_receipts');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${devices}) OR EXISTS(SELECT 1 FROM ${receipts}) OR EXISTS(SELECT 1 FROM ${pushes}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Offline rollback blocked: preserve device cursor and accepted draft evidence.',
			);
		for (const t of [pushes, receipts, devices]) await runQuery(`DROP TABLE ${t}`);
		for (const f of [
			'nrj8n_f34_push_immutable',
			'nrj8n_f34_receipt_guard',
			'nrj8n_f34_device_guard',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
