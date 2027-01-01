import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nAuditChain1796655486770 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const entries = escape.tableName('nrj8n_audit_entries_f70'),
			heads = escape.tableName('nrj8n_audit_heads_f70'),
			packets = escape.tableName('nrj8n_tamper_evident_audit_f70');
		await runQuery(`CREATE TABLE ${entries}(
			tenant_id TEXT NOT NULL,sequence BIGINT NOT NULL CHECK(sequence>0),source TEXT NOT NULL,event_id TEXT NOT NULL,
			event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),prev_hash CHAR(64) NOT NULL CHECK(prev_hash~'^[a-f0-9]{64}$'),
			entry_hash CHAR(64) NOT NULL CHECK(entry_hash~'^[a-f0-9]{64}$'),entry_json JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,sequence),UNIQUE(tenant_id,source,event_id),UNIQUE(tenant_id,sequence,entry_hash),
			CHECK((entry_json->>'sequence'=sequence::text AND entry_json->>'prevHash'=prev_hash AND entry_json->>'entryHash'=entry_hash AND
				entry_json->>'eventDigest'=event_digest AND entry_json->'signed'->'event'->>'tenantId'=tenant_id AND
				entry_json->'signed'->'event'->>'source'=source AND entry_json->'signed'->'event'->>'eventId'=event_id AND entry_json->'signed'->>'signatureHex'~'^[a-f0-9]{128}$') IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${heads}(
			tenant_id TEXT PRIMARY KEY,last_sequence BIGINT NOT NULL CHECK(last_sequence>=0),last_hash CHAR(64) NOT NULL CHECK(last_hash~'^[a-f0-9]{64}$'),
			last_ref BIGINT GENERATED ALWAYS AS (NULLIF(last_sequence,0)) STORED,
			FOREIGN KEY(tenant_id,last_ref,last_hash) REFERENCES ${entries}(tenant_id,sequence,entry_hash),
			CHECK((last_sequence=0)=(last_hash=repeat('0',64)))
		)`);
		await runQuery(`CREATE TABLE ${packets}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,packet_json JSONB NOT NULL,packet_digest CHAR(64) NOT NULL CHECK(packet_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('sealed','exported')),retain_until_ms BIGINT NOT NULL CHECK(retain_until_ms>0),
			receipt_json JSONB,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			CHECK((packet_json->'manifest'->>'tenantId'=tenant_id AND packet_json->'manifest'->>'packetId'=id AND
				(packet_json->'manifest'->>'retainUntilMs')::bigint=retain_until_ms AND (packet_json->'manifest'->>'retentionYears')::int BETWEEN 1 AND 7 AND
				packet_json->'manifest'->>'merkleRoot'~'^[a-f0-9]{64}$' AND packet_json->>'signatureHex'~'^[a-f0-9]{128}$') IS TRUE),
			CHECK(((status='sealed' AND receipt_json IS NULL) OR(status='exported' AND jsonb_typeof(receipt_json)='object' AND
				receipt_json->>'tenantId'=tenant_id AND receipt_json->>'packetId'=id AND receipt_json->>'packetDigest'=packet_digest AND
				receipt_json->>'merkleRoot'=packet_json->'manifest'->>'merkleRoot' AND (receipt_json->>'retainUntilMs')::bigint>=retain_until_ms AND
				receipt_json->>'objectLockMode'='COMPLIANCE' AND (receipt_json->>'immutableVerified')::boolean AND (receipt_json->>'accepted')::boolean)) IS TRUE)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f70_packet_tenant')} ON ${packets}(tenant_id,created_at DESC)`,
		);
		const entryGuard = escape.functionName('nrj8n_f70_entry_guard'),
			headGuard = escape.functionName('nrj8n_f70_head_guard'),
			packetGuard = escape.functionName('nrj8n_f70_packet_guard');
		await runQuery(
			`CREATE FUNCTION ${entryGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Audit source history is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f70_entry_immutable')} BEFORE UPDATE OR DELETE ON ${entries} FOR EACH ROW EXECUTE FUNCTION ${entryGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${headGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Audit head is immutable'; END IF;
			IF NEW.tenant_id<>OLD.tenant_id OR NEW.last_sequence<>OLD.last_sequence+1 OR NOT EXISTS(SELECT 1 FROM ${entries}
				WHERE tenant_id=NEW.tenant_id AND sequence=NEW.last_sequence AND entry_hash=NEW.last_hash AND prev_hash=OLD.last_hash)
				THEN RAISE EXCEPTION 'Audit head must append the actual chained entry'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f70_head_append')} BEFORE UPDATE OR DELETE ON ${heads} FOR EACH ROW EXECUTE FUNCTION ${headGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${packetGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Audit packet history is immutable'; END IF;
			IF (to_jsonb(NEW)-ARRAY['status','receipt_json','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['status','receipt_json','updated_at'])
				OR OLD.status<>'sealed' OR NEW.status<>'exported' THEN RAISE EXCEPTION 'Invalid audit packet evidence transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f70_packet_immutable')} BEFORE UPDATE OR DELETE ON ${packets} FOR EACH ROW EXECUTE FUNCTION ${packetGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const entries = escape.tableName('nrj8n_audit_entries_f70'),
			heads = escape.tableName('nrj8n_audit_heads_f70'),
			packets = escape.tableName('nrj8n_tamper_evident_audit_f70');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${entries}) OR EXISTS(SELECT 1 FROM ${heads}) OR EXISTS(SELECT 1 FROM ${packets}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Audit rollback blocked: preserve compliance evidence.');
		for (const t of [packets, heads, entries]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f70_packet_guard', 'nrj8n_f70_head_guard', 'nrj8n_f70_entry_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
