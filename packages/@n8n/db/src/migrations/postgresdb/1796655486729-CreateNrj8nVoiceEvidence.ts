import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nVoiceEvidence1796655486729 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const sessions = escape.tableName('nrj8n_audio_media_sessions_f29');
		await runQuery(`CREATE TABLE ${sessions}(
			tenant_id TEXT NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,workspace_id TEXT NOT NULL,profile_json JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),
			allow_fallback BOOLEAN NOT NULL,vad_threshold DOUBLE PRECISION NOT NULL CHECK(vad_threshold BETWEEN 0.1 AND 0.95),
			state TEXT NOT NULL CHECK(state IN('queued','processing','completed','interrupted')),lease_id UUID,lease_until TIMESTAMPTZ,
			effective_codec TEXT CHECK(effective_codec IN('pcm16','opus')),ttfa_ms DOUBLE PRECISION CHECK(ttfa_ms>0 AND ttfa_ms<=600000),
			chunk_count INTEGER NOT NULL DEFAULT 0 CHECK(chunk_count BETWEEN 0 AND 1500),byte_count INTEGER NOT NULL DEFAULT 0 CHECK(byte_count BETWEEN 0 AND 3145728),
			audio_digest CHAR(64) CHECK(audio_digest~'^[a-f0-9]{64}$'),command_json JSONB,PRIMARY KEY(tenant_id,id),
			CHECK((profile_json->>'tenantId'=tenant_id AND profile_json->>'actorId'=actor_id AND profile_json->>'workspaceId'=workspace_id AND profile_json->>'mode' IN('synthesize','voice-command')) IS TRUE),
			CHECK((state='processing' AND lease_id IS NOT NULL AND lease_until IS NOT NULL) OR (state<>'processing' AND lease_id IS NULL AND lease_until IS NULL)),
			CHECK((state<>'completed' AND effective_codec IS NULL AND ttfa_ms IS NULL AND chunk_count=0 AND byte_count=0 AND audio_digest IS NULL AND command_json IS NULL)
			 OR (state='completed' AND effective_codec IS NOT NULL AND chunk_count>0 AND byte_count>0 AND audio_digest IS NOT NULL AND
			 ((profile_json->>'mode'='synthesize' AND ttfa_ms IS NOT NULL AND command_json IS NULL AND (effective_codec=profile_json->>'requestedCodec' OR allow_fallback AND profile_json->>'requestedCodec'='opus' AND effective_codec='pcm16'))
			 OR (profile_json->>'mode'='voice-command' AND effective_codec='pcm16' AND ttfa_ms IS NULL AND (command_json->>'requiresConfirmation'='true' AND command_json->>'executed'='false') IS TRUE))))
		)`);
		const guard = escape.functionName('nrj8n_f29_voice_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.state IN('completed','interrupted') OR ROW(NEW.tenant_id,NEW.id,NEW.actor_id,NEW.workspace_id,NEW.profile_json,NEW.profile_digest,NEW.allow_fallback,NEW.vad_threshold) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.actor_id,OLD.workspace_id,OLD.profile_json,OLD.profile_digest,OLD.allow_fallback,OLD.vad_threshold)
			OR NOT ((OLD.state='queued' AND NEW.state IN('processing','interrupted')) OR (OLD.state='processing' AND NEW.state IN('completed','interrupted'))) THEN RAISE EXCEPTION 'Voice session evidence is immutable or transition invalid'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f29_voice_transition')} BEFORE UPDATE OR DELETE ON ${sessions} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const sessions = escape.tableName('nrj8n_audio_media_sessions_f29');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${sessions}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Voice rollback blocked: preserve session evidence.');
		await runQuery(`DROP TABLE ${sessions}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f29_voice_guard')}()`);
	}
}
