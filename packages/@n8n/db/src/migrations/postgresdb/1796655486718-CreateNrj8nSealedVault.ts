import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nSealedVault1796655486718 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const vault = escape.tableName('nrj8n_sealed_vault_f18'),
			nonces = escape.tableName('nrj8n_sealed_vault_nonces_f18');
		await runQuery(`CREATE TABLE ${vault}(
			tenant_id TEXT NOT NULL,vault_id UUID NOT NULL,version INTEGER NOT NULL CHECK(version>0),
			key_version INTEGER NOT NULL CHECK(key_version>0),status TEXT NOT NULL CHECK(status IN('sealed','revoked')),
			nonce_hex VARCHAR(24),ciphertext_hex TEXT,ciphertext_sha256 CHAR(64) NOT NULL CHECK(ciphertext_sha256~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,vault_id),
			CHECK((status='sealed' AND nonce_hex~'^[a-f0-9]{24}$' AND ciphertext_hex~'^([a-f0-9]{2})+$' AND length(ciphertext_hex) BETWEEN 34 AND 16416) IS TRUE
				OR (status='revoked' AND nonce_hex IS NULL AND ciphertext_hex IS NULL))
		)`);
		await runQuery(`CREATE TABLE ${nonces}(
			tenant_id TEXT NOT NULL,vault_id UUID NOT NULL,key_version INTEGER NOT NULL CHECK(key_version>0),
			nonce_hex VARCHAR(24) NOT NULL CHECK(nonce_hex~'^[a-f0-9]{24}$'),
			PRIMARY KEY(tenant_id,vault_id,key_version,nonce_hex),
			FOREIGN KEY(tenant_id,vault_id) REFERENCES ${vault}(tenant_id,vault_id)
		)`);
		const guard = escape.functionName('nrj8n_f18_vault_guard'),
			nonceGuard = escape.functionName('nrj8n_f18_nonce_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='revoked' THEN RAISE EXCEPTION 'Vault tombstone is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.vault_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.vault_id) OR NEW.version<>OLD.version+1
				OR NEW.key_version NOT BETWEEN OLD.key_version AND OLD.key_version+1
				OR (NEW.status='revoked' AND ROW(NEW.key_version,NEW.ciphertext_sha256) IS DISTINCT FROM ROW(OLD.key_version,OLD.ciphertext_sha256))
				THEN RAISE EXCEPTION 'Invalid vault version transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f18_vault_transition')} BEFORE UPDATE OR DELETE ON ${vault} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${nonceGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Vault nonce history is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f18_nonce_immutable')} BEFORE UPDATE OR DELETE ON ${nonces} FOR EACH ROW EXECUTE FUNCTION ${nonceGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const vault = escape.tableName('nrj8n_sealed_vault_f18'),
			nonces = escape.tableName('nrj8n_sealed_vault_nonces_f18');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${vault}) OR EXISTS(SELECT 1 FROM ${nonces}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Vault rollback blocked: preserve ciphertext and nonce evidence.');
		await runQuery(`DROP TABLE ${nonces}`);
		await runQuery(`DROP TABLE ${vault}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f18_nonce_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f18_vault_guard')}()`);
	}
}
