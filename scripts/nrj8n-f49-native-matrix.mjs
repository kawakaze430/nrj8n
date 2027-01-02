import { readFile, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const {
	PROPOSED_TIER1_MATRIX,
} = require('../packages/core/dist/prod-batch-10/features/r03-f49-connector-protocol.js');
const base = 'packages/nodes-base',
	manifest = JSON.parse(await readFile(join(base, 'package.json'), 'utf8'));
if (
	PROPOSED_TIER1_MATRIX.length !== 30 ||
	new Set(PROPOSED_TIER1_MATRIX.map((x) => x.id)).size !== 30
)
	throw Error('Proposed Tier-1 registry must have exactly 30 distinct rows.');
const rows = [];
for (const item of PROPOSED_TIER1_MATRIX) {
	if (item.kind !== 'native') {
		rows.push({
			connectorId: item.id,
			kind: item.kind,
			registrationVerified: false,
			upstreamStatus: 'unconfigured',
		});
		continue;
	}
	const listed = manifest.n8n.nodes.filter(
		(path) =>
			path.startsWith('dist/nodes/' + item.nodeRef + '/') && !path.includes('Trigger.node.js'),
	);
	if (!listed.length) throw Error('Native connector missing from actual node registry: ' + item.id);
	const artifacts = [];
	for (const path of listed) {
		const info = await stat(join(base, path));
		if (!info.isFile() || !info.size) throw Error('Native connector build missing: ' + path);
		artifacts.push({
			path,
			sha256: createHash('sha256')
				.update(await readFile(join(base, path)))
				.digest('hex'),
		});
	}
	rows.push({
		connectorId: item.id,
		kind: item.kind,
		registrationVerified: true,
		artifacts,
		upstreamStatus: 'unconfigured',
	});
}
console.log(
	JSON.stringify(
		{
			matrix: 'proposed 30 connectors; native registration only, not upstream API certification',
			registered: rows.filter((r) => r.registrationVerified).length,
			externalUnconfigured: rows.filter((r) => !r.registrationVerified).length,
			rows,
		},
		null,
		2,
	),
);
