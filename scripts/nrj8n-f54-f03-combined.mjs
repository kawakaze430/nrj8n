// Runner-only integration overlay. No branch is merged/pushed and no file is
// fetched from a mutable ref. Test the real canonical F03 peer, not a copy shim.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
const peer = '9708bfbf1d2c53f0acb2f6b408f18955ba93124b';
const git = (...args) =>
	execFileSync('git', args, { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });
git('cat-file', '-e', peer + '^{commit}');
const paths = [
	'packages/core/src/prod-batch-1/features/r03-f03-hitl-approvals.ts',
	'packages/core/src/prod-batch-1/features/r03-f03-runtime-bridge.ts',
	'packages/@n8n/db/src/migrations/postgresdb/1796655486703-CreateNrj8nHitlApprovalState.ts',
	'packages/@n8n/db/src/migrations/postgres/177000010300-CreateNrj8nR03F03Table.sql',
	'packages/cli/src/controllers/nrj8n-hitl-approval.controller.ts',
];
for (const path of paths) {
	const content = git('show', peer + ':' + path);
	if (existsSync(path) && readFileSync(path, 'utf8') !== content)
		throw Error('Existing F03 peer differs; update verified integration pin: ' + path);
	mkdirSync(dirname(path), { recursive: true });
	writeFileSync(path, content);
}
const index = 'packages/core/src/index.ts';
let contents = readFileSync(index, 'utf8');
if (!contents.includes('readF03CardSnapshot')) {
	contents +=
		"\nexport {HitlApprovalService,HitlApprovalError,CreateHitlApprovalSchema,UpdateHitlApprovalSchema,createHitlApprovalTransaction,decideHitlApprovalTransaction,readF03CardSnapshot,commitF03CardDecisionInTransaction,type HitlApprovalPayload,type HitlWorkflowAuthorizer} from './prod-batch-1/features/r03-f03-hitl-approvals';\n";
	contents +=
		"export {ConfiguredHitlRuntimeAuthority,HitlRuntimeEnvelopeSchema,HITL_RUNTIME_KEY_PREFIX,HITL_RUNTIME_METADATA,hitlRuntimeIdempotencyKey,type HitlRuntimeStep} from './prod-batch-1/features/r03-f03-runtime-bridge';\n";
	if (!contents.includes('export { PostgresFeatureStateRepository'))
		contents +=
			"export {PostgresFeatureStateRepository} from './prod-batch-1/db/postgres-repository';\n";
	if (!/export\s*\{[^}]*\bqualifyNrj8nTable\b[^}]*\}\s*from/.test(contents))
		contents += "export {qualifyNrj8nTable} from './prod-batch-1/db/postgres-repository';\n";
	writeFileSync(index, contents);
}
for (const path of [
	'packages/cli/src/server.ts',
	'packages/cli/test/integration/shared/utils/test-server.ts',
]) {
	let s = readFileSync(path, 'utf8');
	if (!s.includes('nrj8n-hitl-approval.controller.js')) {
		const line = s.match(
			/^([ \t]*)await import\('@\/controllers\/nrj8n-hitl-cards.controller.js'\);$/m,
		);
		if (!line) throw Error('Missing native F54 registration: ' + path);
		s = s.replace(
			line[0],
			line[0] + '\n' + line[1] + "await import('@/controllers/nrj8n-hitl-approval.controller.js');",
		);
		writeFileSync(path, s);
	}
}
git(
	'add',
	'--',
	...paths,
	index,
	'packages/cli/src/server.ts',
	'packages/cli/test/integration/shared/utils/test-server.ts',
);
console.log(
	'Combined F54 head ' + git('rev-parse', 'HEAD').trim() + ' with exact F03 peer ' + peer,
);
