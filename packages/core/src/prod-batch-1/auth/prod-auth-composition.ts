import { AuthGuardError, Nrj8nAuthGuard } from '../../security/nrj8n-auth-guard';
import {
	PostgresApiKeyRepository,
	PostgresTenantMembershipRepository,
	type SqlQueryExecutor,
} from '../db/postgres-repository';

export interface ValidatedBatch1Env {
	readonly jwtSecret: string;
	readonly encryptionKeyHex: string;
	readonly signingSecret: string;
}

export function loadValidatedBatch1Env(
	env: Record<string, string | undefined> = process.env,
): ValidatedBatch1Env {
	const jwtSecret = env.NRJ8N_AUTH_JWT_SECRET?.trim() ?? '';
	if (jwtSecret.length < 32) {
		throw new AuthGuardError(
			500,
			'ENV_JWT_SECRET_INVALID',
			'NRJ8N_AUTH_JWT_SECRET must be set and at least 32 characters long.',
		);
	}

	const encryptionKeyHex = env.NRJ8N_ENCRYPTION_KEY?.trim() ?? '';
	if (!/^[0-9a-fA-F]{64}$/.test(encryptionKeyHex)) {
		throw new AuthGuardError(
			500,
			'ENV_ENCRYPTION_KEY_INVALID',
			'NRJ8N_ENCRYPTION_KEY must be a 64-character hex string (32 bytes for AES-256-GCM).',
		);
	}

	const signingSecret = env.NRJ8N_SIGNING_SECRET?.trim() ?? '';
	if (signingSecret.length < 32) {
		throw new AuthGuardError(
			500,
			'ENV_SIGNING_SECRET_INVALID',
			'NRJ8N_SIGNING_SECRET must be set and at least 32 characters long.',
		);
	}

	return {
		jwtSecret,
		encryptionKeyHex,
		signingSecret,
	};
}

export function createProductionAuthGuard(params: {
	db: SqlQueryExecutor;
	env?: Record<string, string | undefined>;
	clock?: () => number;
}): { guard: Nrj8nAuthGuard; validatedEnv: ValidatedBatch1Env } {
	const validatedEnv = loadValidatedBatch1Env(params.env);
	const apiKeyRepo = new PostgresApiKeyRepository(params.db);
	const membershipRepo = new PostgresTenantMembershipRepository(params.db);
	const guard = new Nrj8nAuthGuard({
		jwtSecret: validatedEnv.jwtSecret,
		apiKeyRepo,
		membershipRepo,
		clock: params.clock,
	});
	return { guard, validatedEnv };
}
