import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nAutonomousPhaseStore1796655486780 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const jobs = escape.tableName('nrj8n_autonomous_nl_exec_f80'),
			receipts = escape.tableName('nrj8n_autonomous_phase_receipts_f80');
		await runQuery(`CREATE TABLE ${jobs}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			payload JSONB NOT NULL,created_by TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),
			CHECK(jsonb_typeof(payload)='object' AND payload ?& ARRAY['createdBy','requestDigest','encryptedBrief','mcpToolSurface',
				'maxBudgetCents','maxLoopSteps','spentCents','stepsUsed','reservedCents','reservedSteps','phase','executionStatus','requiresApproval','hasPayment'] AND
				NOT(payload ?| ARRAY['naturalLanguageBrief','hitlApprovedBy','merkleAuditDigestSha256','hasExternalWriteOrPayment']) AND
				payload->>'createdBy'=created_by AND payload->>'requestDigest'~'^[a-f0-9]{64}$' AND payload->'encryptedBrief'->>'alg'='AES-256-GCM' AND
				(payload->>'maxBudgetCents')::integer BETWEEN 1 AND 50000 AND (payload->>'maxLoopSteps')::integer BETWEEN 1 AND 50 AND
				(payload->>'spentCents')::integer>=0 AND (payload->>'reservedCents')::integer>=0 AND
				(payload->>'spentCents')::integer+(payload->>'reservedCents')::integer<=(payload->>'maxBudgetCents')::integer AND
				(payload->>'stepsUsed')::integer>=0 AND (payload->>'reservedSteps')::integer>=0 AND
				(payload->>'stepsUsed')::integer+(payload->>'reservedSteps')::integer<=(payload->>'maxLoopSteps')::integer AND
				(payload->>'executionStatus') IN('planning_queued','planned','shadow_queued','awaiting_hitl','shadow_verified','promotion_queued','promoted','rollback_queued','rolled_back','budget_review') AND
				((payload->>'executionStatus' IN('planning_queued','shadow_queued','promotion_queued','rollback_queued'))=(payload->>'phase' IS NOT NULL)) AND
				(payload->>'phase' IS NULL OR ((payload->>'reservedCents')::integer>0 AND (payload->>'reservedSteps')::integer>0)) AND
				(payload->>'executionStatus'='budget_review' OR payload->>'phase' IS NOT NULL OR ((payload->>'reservedCents')::integer=0 AND (payload->>'reservedSteps')::integer=0)) AND
				(payload->>'executionStatus' NOT IN('promotion_queued','promoted','rollback_queued','rolled_back') OR payload->'hasPayment'='false'::jsonb) AND
				(payload->>'executionStatus' NOT IN('promoted','rolled_back') OR (payload ?& ARRAY['deploymentReceiptDigest','shadowEvidenceDigest','planDigest'] AND
					(payload->'requiresApproval'='false'::jsonb OR payload ? 'approvalEvidenceDigest'))))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f80_job_recent')} ON ${jobs}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${receipts}(
			tenant_id TEXT NOT NULL,job_id TEXT NOT NULL,phase_version INTEGER NOT NULL,phase TEXT NOT NULL CHECK(phase IN('plan','shadow','promote','rollback')),
			receipt_digest CHAR(64) NOT NULL CHECK(receipt_digest~'^[a-f0-9]{64}$'),status TEXT NOT NULL CHECK(status IN('verified','budget_review')),
			cost_cents BIGINT NOT NULL CHECK(cost_cents>=0),steps BIGINT NOT NULL CHECK(steps>=0),approval_digest CHAR(64) CHECK(approval_digest~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,job_id,phase_version),
			FOREIGN KEY(tenant_id,job_id) REFERENCES ${jobs}(tenant_id,id) ON DELETE RESTRICT
		)`);
		const receiptGuard = escape.functionName('nrj8n_f80_receipt_guard');
		await runQuery(`CREATE FUNCTION ${receiptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Autonomous phase receipt is immutable'; END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f80_receipt_immutable')} BEFORE UPDATE OR DELETE ON ${receipts} FOR EACH ROW EXECUTE FUNCTION ${receiptGuard}()`,
		);
		const jobGuard = escape.functionName('nrj8n_f80_job_guard');
		await runQuery(`CREATE FUNCTION ${jobGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			DECLARE old_status TEXT;new_status TEXT;
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Autonomous job receipt history is immutable'; END IF;
				old_status:=OLD.payload->>'executionStatus';new_status:=NEW.payload->>'executionStatus';
				IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.created_by IS DISTINCT FROM OLD.created_by OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR NEW.version<>OLD.version+1 OR
					(NEW.payload-ARRAY['encryptedPlan','planDigest','requiresApproval','hasPayment','spentCents','stepsUsed','reservedCents','reservedSteps','phase',
						'approvalId','approvalEvidenceDigest','shadowEvidenceDigest','deploymentReceiptDigest','executionStatus','degradedFallbackUsed','cloudEvent']) IS DISTINCT FROM
					(OLD.payload-ARRAY['encryptedPlan','planDigest','requiresApproval','hasPayment','spentCents','stepsUsed','reservedCents','reservedSteps','phase',
						'approvalId','approvalEvidenceDigest','shadowEvidenceDigest','deploymentReceiptDigest','executionStatus','degradedFallbackUsed','cloudEvent']) OR
					(NEW.payload->>'spentCents')::integer<(OLD.payload->>'spentCents')::integer OR (NEW.payload->>'stepsUsed')::integer<(OLD.payload->>'stepsUsed')::integer OR
					(OLD.payload ? 'planDigest' AND NEW.payload->>'planDigest' IS DISTINCT FROM OLD.payload->>'planDigest') OR
					(OLD.payload->'requiresApproval'='true'::jsonb AND NEW.payload->'requiresApproval'<>'true'::jsonb) OR
					(OLD.payload->'hasPayment'='true'::jsonb AND NEW.payload->'hasPayment'<>'true'::jsonb)
					THEN RAISE EXCEPTION 'Autonomous identity, plan or budget regression'; END IF;
				IF NOT ((old_status='planning_queued' AND new_status IN('planned','budget_review')) OR
					(old_status='planned' AND new_status='shadow_queued') OR
					(old_status='shadow_queued' AND new_status IN('awaiting_hitl','shadow_verified','budget_review')) OR
					(old_status IN('awaiting_hitl','shadow_verified') AND new_status='promotion_queued') OR
					(old_status='promotion_queued' AND new_status IN('promoted','budget_review')) OR
					(old_status='promoted' AND new_status='rollback_queued') OR
					(old_status='rollback_queued' AND new_status IN('rolled_back','budget_review'))) THEN
					RAISE EXCEPTION 'Autonomous phase transition invalid'; END IF;
				IF OLD.payload->>'phase' IS NOT NULL AND NOT EXISTS(SELECT 1 FROM ${receipts} r WHERE r.tenant_id=OLD.tenant_id
					AND r.job_id=OLD.id AND r.phase_version=OLD.version AND r.phase=OLD.payload->>'phase' AND
					((new_status='budget_review' AND r.status='budget_review' AND (r.cost_cents>(OLD.payload->>'reservedCents')::integer OR r.steps>(OLD.payload->>'reservedSteps')::integer)) OR (new_status<>'budget_review' AND r.status='verified' AND
						r.cost_cents<=(OLD.payload->>'reservedCents')::integer AND r.steps<=(OLD.payload->>'reservedSteps')::integer AND
						(NEW.payload->>'spentCents')::integer=(OLD.payload->>'spentCents')::integer+r.cost_cents AND
						(NEW.payload->>'stepsUsed')::integer=(OLD.payload->>'stepsUsed')::integer+r.steps AND
						(new_status NOT IN('promoted','rolled_back') OR OLD.payload->'requiresApproval'='false'::jsonb OR r.approval_digest=NEW.payload->>'approvalEvidenceDigest'))))
					THEN RAISE EXCEPTION 'Autonomous phase must have verified bounded receipt'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f80_job_immutable')} BEFORE UPDATE OR DELETE ON ${jobs} FOR EACH ROW EXECUTE FUNCTION ${jobGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const jobs = escape.tableName('nrj8n_autonomous_nl_exec_f80'),
			receipts = escape.tableName('nrj8n_autonomous_phase_receipts_f80');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${jobs}) OR EXISTS(SELECT 1 FROM ${receipts}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('Autonomous rollback blocked: preserve phase and budget evidence.');
		await runQuery(`DROP TABLE ${receipts}`);
		await runQuery(`DROP TABLE ${jobs}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f80_receipt_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f80_job_guard')}()`);
	}
}
