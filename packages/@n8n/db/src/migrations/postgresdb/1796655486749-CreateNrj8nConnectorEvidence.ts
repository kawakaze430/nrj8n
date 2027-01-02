import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nConnectorEvidence1796655486749 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const heads = escape.tableName('nrj8n_tier1_connector_health_f49'),
			contracts = escape.tableName('nrj8n_f49_contracts'),
			observations = escape.tableName('nrj8n_f49_observations'),
			budgets = escape.tableName('nrj8n_f49_rate_budgets'),
			reservations = escape.tableName('nrj8n_f49_reservations');
		await runQuery(
			`CREATE TABLE ${heads}(tenant_id TEXT NOT NULL,connection_ref TEXT NOT NULL,workspace_id TEXT NOT NULL,connector_id TEXT NOT NULL,current_revision INTEGER NOT NULL CHECK(current_revision>0),tier TEXT NOT NULL CHECK(tier IN('tier-1','mcp-http')),PRIMARY KEY(tenant_id,connection_ref))`,
		);
		await runQuery(
			`CREATE TABLE ${contracts}(tenant_id TEXT NOT NULL,connection_ref TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),contract_digest CHAR(64) NOT NULL CHECK(contract_digest~'^[a-f0-9]{64}$'),contract_json JSONB NOT NULL,PRIMARY KEY(tenant_id,connection_ref,revision),UNIQUE(tenant_id,connection_ref,contract_digest),FOREIGN KEY(tenant_id,connection_ref) REFERENCES ${heads}(tenant_id,connection_ref),CHECK((contract_json->>'tenantId'=tenant_id AND contract_json->>'connectionRef'=connection_ref AND jsonb_array_length(contract_json->'caseIds') BETWEEN 3 AND 100) IS TRUE))`,
		);
		await runQuery(
			`ALTER TABLE ${heads} ADD CONSTRAINT ${escape.columnName('nrj8n_f49_current_revision_fk')} FOREIGN KEY(tenant_id,connection_ref,current_revision) REFERENCES ${contracts}(tenant_id,connection_ref,revision) DEFERRABLE INITIALLY DEFERRED`,
		);
		await runQuery(
			`CREATE TABLE ${observations}(tenant_id TEXT NOT NULL,connection_ref TEXT NOT NULL,revision INTEGER NOT NULL,run_id TEXT NOT NULL,observed_at_ms BIGINT NOT NULL CHECK(observed_at_ms>0),digest CHAR(64) NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),body JSONB NOT NULL,signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),PRIMARY KEY(tenant_id,connection_ref,revision,run_id),UNIQUE(tenant_id,connection_ref,revision,observed_at_ms),FOREIGN KEY(tenant_id,connection_ref,revision) REFERENCES ${contracts}(tenant_id,connection_ref,revision),CHECK((body->>'tenantId'=tenant_id AND body->>'connectionRef'=connection_ref AND body->>'runId'=run_id AND (body->>'observedAtMs')::bigint=observed_at_ms AND jsonb_array_length(body->'caseResults') BETWEEN 3 AND 100) IS TRUE))`,
		);
		await runQuery(
			`CREATE TABLE ${budgets}(tenant_id TEXT NOT NULL,connection_ref TEXT NOT NULL,window_id TEXT NOT NULL,reset_at_ms BIGINT NOT NULL,observed_at_ms BIGINT NOT NULL,rate_limit INTEGER NOT NULL CHECK(rate_limit BETWEEN 1 AND 10000000),remaining INTEGER NOT NULL CHECK(remaining>=0 AND remaining<=rate_limit),PRIMARY KEY(tenant_id,connection_ref),FOREIGN KEY(tenant_id,connection_ref) REFERENCES ${heads}(tenant_id,connection_ref),CHECK(reset_at_ms>observed_at_ms))`,
		);
		await runQuery(
			`CREATE TABLE ${reservations}(tenant_id TEXT NOT NULL,connection_ref TEXT NOT NULL,revision INTEGER NOT NULL,operation_id TEXT NOT NULL,window_id TEXT NOT NULL,units INTEGER NOT NULL CHECK(units BETWEEN 1 AND 10000),request_digest CHAR(64) NOT NULL CHECK(request_digest~'^[a-f0-9]{64}$'),remaining_after INTEGER NOT NULL CHECK(remaining_after>=0),created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,connection_ref,operation_id),FOREIGN KEY(tenant_id,connection_ref,revision) REFERENCES ${contracts}(tenant_id,connection_ref,revision))`,
		);
		const immutable = escape.functionName('nrj8n_f49_immutable'),
			headGuard = escape.functionName('nrj8n_f49_head_guard'),
			budgetGuard = escape.functionName('nrj8n_f49_budget_guard');
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Connector certification evidence immutable'; END; $$`,
		);
		for (const [table, name] of [
			[contracts, 'contract'],
			[observations, 'observation'],
			[reservations, 'reservation'],
		])
			await runQuery(
				`CREATE TRIGGER ${escape.triggerName('nrj8n_f49_' + name + '_immutable')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
			);
		await runQuery(
			`CREATE FUNCTION ${headGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.tier='mcp-http' OR ROW(NEW.tenant_id,NEW.connection_ref,NEW.workspace_id,NEW.connector_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.connection_ref,OLD.workspace_id,OLD.connector_id) OR NOT ((NEW.tier='tier-1' AND NEW.current_revision=OLD.current_revision+1) OR (NEW.tier='mcp-http' AND NEW.current_revision=OLD.current_revision)) THEN RAISE EXCEPTION 'Connector revision or tier transition denied'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f49_head_transition')} BEFORE UPDATE OR DELETE ON ${heads} FOR EACH ROW EXECUTE FUNCTION ${headGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${budgetGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR ROW(NEW.tenant_id,NEW.connection_ref) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.connection_ref) OR NEW.observed_at_ms<OLD.observed_at_ms OR (NEW.window_id=OLD.window_id AND (NEW.reset_at_ms<>OLD.reset_at_ms OR NEW.remaining>OLD.remaining)) OR (NEW.window_id<>OLD.window_id AND (OLD.reset_at_ms>floor(extract(epoch FROM clock_timestamp())*1000)::bigint OR NEW.reset_at_ms<=OLD.reset_at_ms OR NEW.observed_at_ms<=OLD.observed_at_ms)) THEN RAISE EXCEPTION 'Untrusted rate replenishment denied'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f49_rate_transition')} BEFORE UPDATE OR DELETE ON ${budgets} FOR EACH ROW EXECUTE FUNCTION ${budgetGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const heads = escape.tableName('nrj8n_tier1_connector_health_f49'),
			contracts = escape.tableName('nrj8n_f49_contracts'),
			observations = escape.tableName('nrj8n_f49_observations'),
			budgets = escape.tableName('nrj8n_f49_rate_budgets'),
			reservations = escape.tableName('nrj8n_f49_reservations');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${heads}) OR EXISTS(SELECT 1 FROM ${contracts}) OR EXISTS(SELECT 1 FROM ${observations}) OR EXISTS(SELECT 1 FROM ${budgets}) OR EXISTS(SELECT 1 FROM ${reservations}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Connector rollback blocked: preserve contract and spending evidence.');
		await runQuery(
			`ALTER TABLE ${heads} DROP CONSTRAINT ${escape.columnName('nrj8n_f49_current_revision_fk')}`,
		);
		for (const t of [reservations, budgets, observations, contracts, heads])
			await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f49_budget_guard', 'nrj8n_f49_head_guard', 'nrj8n_f49_immutable'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
