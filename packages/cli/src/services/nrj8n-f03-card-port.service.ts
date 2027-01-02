import { Service } from '@n8n/di';
import { ServiceUnavailableError } from '@n8n/errors';
import * as Core from 'n8n-core';
import type {
	CanonicalCardPort,
	CardBinding,
	CardAction,
	CardDecisionReceipt,
	SqlQueryExecutor,
} from 'n8n-core';

type Principal = { tenantId: string; actorId: string };
type Authorize = (
	db: SqlQueryExecutor,
	p: Principal,
	workflowId: string,
	approvers: readonly string[],
) => Promise<boolean>;
type Commit = (
	db: SqlQueryExecutor,
	p: Principal,
	binding: CardBinding,
	action: CardAction,
	editSummary: string | null,
	authorize: Authorize,
) => Promise<CardDecisionReceipt>;
/** Independent F54 branch compiles without F03 installed; the production
 * integrated host requires exactly F03's canonical DB-only port. No fallback. */
@Service()
export class Nrj8nF03CardPortFactory {
	create(authorize: Authorize): CanonicalCardPort {
		const read: unknown = Reflect.get(Core, 'readF03CardSnapshot'),
			commit: unknown = Reflect.get(Core, 'commitF03CardDecisionInTransaction');
		if (typeof read !== 'function' || typeof commit !== 'function')
			throw new ServiceUnavailableError('Canonical F03 approval storage is not installed.');
		const canonicalRead = read as CanonicalCardPort['read'],
			canonicalCommit = commit as Commit;
		return {
			read: async (db, tenant, id, recipient) => await canonicalRead(db, tenant, id, recipient),
			commit: async (db, p, b, action, summary) =>
				await canonicalCommit(db, p, b, action, summary, authorize),
		};
	}
}
