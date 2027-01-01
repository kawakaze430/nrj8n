import { execFileSync } from 'node:child_process';
import { parse } from 'yaml';
import { fingerprintPublicContract, comparePublicContracts } from './nrj8n-contract-drift-core.mjs';

const [base, head] = process.argv.slice(2);
if (![base, head].every((x) => /^[a-f0-9]{40}$/.test(x ?? '')))
	throw Error('Exact base and checked-out head SHAs required.');
const prefix = 'packages/cli/src/public-api/v1/';
const load = (sha) => (path) =>
	parse(
		execFileSync('git', ['show', sha + ':' + path], {
			encoding: 'utf8',
			maxBuffer: 8 * 1024 * 1024,
		}),
	);
const read = (sha) =>
	fingerprintPublicContract(
		load(sha),
		prefix + 'openapi.yml',
		prefix + 'openapi.decorator-routes.generated.yml',
	);
const previous = read(base),
	current = read(head),
	result = comparePublicContracts(previous, current);
process.stdout.write(
	JSON.stringify(
		{
			base,
			head,
			baselineOperations: previous.operations.size,
			currentOperations: current.operations.size,
			baselineFiles: previous.files,
			currentFiles: current.files,
			...result,
		},
		null,
		2,
	) + '\n',
);
if (!result.passed) {
	process.stderr.write(
		'Existing public API contract drift requires explicitly versioned review. Gate is conservative; additions of new routes are allowed.\n',
	);
	process.exitCode = 1;
}
