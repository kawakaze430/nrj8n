import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nScimEvidence1796655486727 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const connections = escape.tableName('nrj8n_scim_connections_f27'),
			revisions = escape.tableName('nrj8n_scim_revisions_f27'),
			audit = escape.tableName('nrj8n_scim_audit_f27');
		await runQuery(`CREATE TABLE ${connections}(
			tenant_id TEXT NOT NULL,connection_id TEXT NOT NULL,protocol TEXT NOT NULL CHECK(protocol IN('saml2','oidc')),
			source_version INTEGER NOT NULL CHECK(source_version>0),version INTEGER NOT NULL CHECK(version>0),
			applied_version INTEGER NOT NULL CHECK(applied_version>=0),
			phase TEXT NOT NULL CHECK(phase IN('pending','active','suspended')),
			audit_sequence INTEGER NOT NULL CHECK(audit_sequence>=0),audit_head CHAR(64) NOT NULL CHECK(audit_head~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,connection_id),
			CHECK((phase='pending' AND applied_version=version-1) OR (phase IN('active','suspended') AND applied_version=version))
		)`);
		await runQuery(`CREATE TABLE ${revisions}(
			tenant_id TEXT NOT NULL,connection_id TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>0),source_version INTEGER NOT NULL CHECK(source_version>0),
			target_phase TEXT NOT NULL CHECK(target_phase IN('active','suspended')),tuple_json JSONB NOT NULL,
			tuple_digest CHAR(64) NOT NULL CHECK(tuple_digest~'^[a-f0-9]{64}$'),snapshot_digest CHAR(64) NOT NULL CHECK(snapshot_digest~'^[a-f0-9]{64}$'),
			operation_id CHAR(64) NOT NULL UNIQUE CHECK(operation_id~'^[a-f0-9]{64}$'),receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),
			PRIMARY KEY(tenant_id,connection_id,version),FOREIGN KEY(tenant_id,connection_id) REFERENCES ${connections}(tenant_id,connection_id),
			CHECK((jsonb_typeof(tuple_json)='array' AND jsonb_array_length(tuple_json)<=10000) IS TRUE),
			CHECK(target_phase<>'suspended' OR jsonb_array_length(tuple_json)=0),
			CHECK((receipt_json IS NULL)=(receipt_signature IS NULL)),
			CHECK(receipt_json IS NULL OR ((receipt_json->>'version')::int=version AND receipt_json->>'tenantId'=tenant_id AND
				receipt_json->>'connectionId'=connection_id AND receipt_json->>'tupleDigest'=tuple_digest AND receipt_json->>'operationId'=operation_id AND
				(receipt_json->>'actualAppliedVersion')::int=version AND receipt_json->>'atomicReplace'='true') IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${audit}(
			tenant_id TEXT NOT NULL,connection_id TEXT NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>0),action TEXT NOT NULL,actor_id TEXT NOT NULL,
			timestamp_ms BIGINT NOT NULL CHECK(timestamp_ms>=0),details_digest CHAR(64) NOT NULL CHECK(details_digest~'^[a-f0-9]{64}$'),
			previous_hash CHAR(64) NOT NULL CHECK(previous_hash~'^[a-f0-9]{64}$'),entry_hash CHAR(64) NOT NULL CHECK(entry_hash~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,connection_id,sequence),FOREIGN KEY(tenant_id,connection_id) REFERENCES ${connections}(tenant_id,connection_id)
		)`);
		const guard = escape.functionName('nrj8n_f27_connection_guard'),
			revisionGuard = escape.functionName('nrj8n_f27_revision_guard'),
			auditGuard = escape.functionName('nrj8n_f27_audit_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'SCIM connection evidence is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.connection_id,NEW.protocol) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.connection_id,OLD.protocol) OR NEW.source_version<OLD.source_version
				THEN RAISE EXCEPTION 'SCIM connection scope is immutable'; END IF;
			IF NEW.audit_sequence<>OLD.audit_sequence OR NEW.audit_head<>OLD.audit_head THEN
				IF NEW.audit_sequence<>OLD.audit_sequence+1 OR ROW(NEW.version,NEW.applied_version,NEW.phase,NEW.source_version) IS DISTINCT FROM ROW(OLD.version,OLD.applied_version,OLD.phase,OLD.source_version)
					OR NOT EXISTS(SELECT 1 FROM ${audit} WHERE tenant_id=NEW.tenant_id AND connection_id=NEW.connection_id AND sequence=NEW.audit_sequence AND previous_hash=OLD.audit_head AND entry_hash=NEW.audit_head)
					THEN RAISE EXCEPTION 'Invalid SCIM audit head'; END IF;
			ELSIF NEW.version=OLD.version+1 THEN
				IF OLD.phase='pending' OR NEW.phase<>'pending' OR NEW.applied_version<>OLD.applied_version
					OR NOT EXISTS(SELECT 1 FROM ${revisions} WHERE tenant_id=NEW.tenant_id AND connection_id=NEW.connection_id AND version=NEW.version AND source_version=NEW.source_version AND receipt_json IS NULL)
					THEN RAISE EXCEPTION 'Invalid pending SCIM revision'; END IF;
			ELSIF NEW.version=OLD.version AND OLD.phase='pending' AND NEW.applied_version=NEW.version THEN
				IF NEW.source_version<>OLD.source_version OR NOT EXISTS(SELECT 1 FROM ${revisions} WHERE tenant_id=NEW.tenant_id AND connection_id=NEW.connection_id AND version=NEW.version AND target_phase=NEW.phase AND receipt_json IS NOT NULL)
					THEN RAISE EXCEPTION 'Missing atomic SCIM receipt'; END IF;
			ELSE RAISE EXCEPTION 'Invalid SCIM connection transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f27_connection_transition')} BEFORE UPDATE OR DELETE ON ${connections} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(`CREATE FUNCTION ${revisionGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.receipt_json IS NOT NULL THEN RAISE EXCEPTION 'SCIM revision evidence is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.connection_id,NEW.version,NEW.source_version,NEW.target_phase,NEW.tuple_json,NEW.tuple_digest,NEW.snapshot_digest,NEW.operation_id) IS DISTINCT FROM
				ROW(OLD.tenant_id,OLD.connection_id,OLD.version,OLD.source_version,OLD.target_phase,OLD.tuple_json,OLD.tuple_digest,OLD.snapshot_digest,OLD.operation_id)
				OR NEW.receipt_json IS NULL THEN RAISE EXCEPTION 'Invalid SCIM receipt transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f27_revision_immutable')} BEFORE UPDATE OR DELETE ON ${revisions} FOR EACH ROW EXECUTE FUNCTION ${revisionGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${auditGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'SCIM audit evidence is immutable'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${connections} WHERE tenant_id=NEW.tenant_id AND connection_id=NEW.connection_id AND audit_sequence+1=NEW.sequence AND audit_head=NEW.previous_hash)
				THEN RAISE EXCEPTION 'Invalid SCIM audit sequence'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f27_audit_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${audit} FOR EACH ROW EXECUTE FUNCTION ${auditGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const connections = escape.tableName('nrj8n_scim_connections_f27'),
			revisions = escape.tableName('nrj8n_scim_revisions_f27'),
			audit = escape.tableName('nrj8n_scim_audit_f27');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${connections}) OR EXISTS(SELECT 1 FROM ${revisions}) OR EXISTS(SELECT 1 FROM ${audit}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('SCIM rollback blocked: preserve provisioning and audit evidence.');
		for (const t of [audit, revisions, connections]) await runQuery(`DROP TABLE ${t}`);
		for (const f of [
			'nrj8n_f27_audit_guard',
			'nrj8n_f27_revision_guard',
			'nrj8n_f27_connection_guard',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
