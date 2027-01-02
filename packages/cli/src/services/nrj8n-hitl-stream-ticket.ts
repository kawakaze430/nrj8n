import { createHash, randomBytes } from 'node:crypto';
import { qualifyNrj8nTable, type SqlQueryExecutor } from 'n8n-core';

export const HITL_WS_PATH = '/api/v2/nrj8n/human-in-the-loop-approval-nodes/ws';
export const HITL_WS_PROTOCOL = 'nrj8n-f03-v1';
export const HITL_TICKET_PREFIX = 'nrj8n-f03-ticket.';
export const HITL_TICKET_TTL_MS = 30000;

export interface HitlStreamScope extends Record<string, unknown> {
	tenant_id: string;
	actor_id: string;
	workflow_id: string;
	approval_id: string;
	after_version: number;
}

const digest = (value: string) => createHash('sha256').update(value, 'utf8').digest('hex');
const tokenPattern = /^[a-f0-9]{64}$/;
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f03_stream_tickets');

export async function issueHitlStreamTicket(
	db: SqlQueryExecutor,
	scope: HitlStreamScope,
	cookie: string,
	origin: string,
) {
	if (!cookie || !origin) throw new Error('Invalid approval stream session.');
	const ticket = randomBytes(32).toString('hex');
	await db.query(
		`DELETE FROM ${table(db)} WHERE token_digest IN (
			SELECT token_digest FROM ${table(db)} WHERE expires_at<=clock_timestamp()
			ORDER BY expires_at LIMIT 256
		)`,
	);
	const saved = await db.query(
		`INSERT INTO ${table(db)}
		(token_digest,session_digest,tenant_id,actor_id,workflow_id,approval_id,origin,after_version,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+interval '30 seconds') RETURNING token_digest`,
		[digest(ticket), digest(cookie), scope.tenant_id, scope.actor_id, scope.workflow_id, scope.approval_id, origin, scope.after_version],
	);
	if (saved.rowCount !== 1) throw new Error('Approval stream ticket unavailable.');
	return { schemaVersion: 1, ticket, expiresInMs: HITL_TICKET_TTL_MS };
}

export async function consumeHitlStreamTicket(
	db: SqlQueryExecutor,
	ticket: string,
	actorId: string,
	cookie: string,
	origin: string,
): Promise<HitlStreamScope | null> {
	if (!tokenPattern.test(ticket) || !cookie || !origin) return null;
	const result = await db.query<HitlStreamScope>(
		`DELETE FROM ${table(db)}
		WHERE token_digest=$1 AND session_digest=$2 AND actor_id=$3 AND origin=$4
		AND expires_at>clock_timestamp()
		RETURNING tenant_id,actor_id,workflow_id,approval_id,after_version`,
		[digest(ticket), digest(cookie), actorId, origin],
	);
	return result.rows[0] ?? null;
}

export function ticketFromProtocols(header: string | undefined) {
	if (!header || header.length > 256) return null;
	const parts = header.split(',').map(part => part.trim());
	if (parts.length !== 2 || parts[0] !== HITL_WS_PROTOCOL || !parts[1]?.startsWith(HITL_TICKET_PREFIX))
		return null;
	const ticket = parts[1].slice(HITL_TICKET_PREFIX.length);
	return tokenPattern.test(ticket) ? ticket : null;
}
