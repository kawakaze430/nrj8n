import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { parse } from 'yaml';
const require = createRequire(import.meta.url);
const {
	serializeGitOpsArtifact,
	parseGitOpsArtifact,
	validateGitOpsWorkflow,
} = require('../packages/core/dist/prod-batch-11/features/r03-f53-artifact-codec.js');
for (let i = 0; i < 100; i++) {
	const source = {
		id: 'flow',
		name: 'workflow ' + i,
		active: false,
		nodes: [
			{
				id: 'a',
				name: 'A',
				type: 'n8n-nodes-base.set',
				parameters: {
					empty: [],
					mapping: {},
					literal: 'true',
					value: 'first\nsecond\u0085\u2028\u2029',
					amount: i + 0.25,
				},
				credentials: { test: { id: 'reference', name: 'credential' } },
				position: [0, 0],
			},
			{ id: 'b', name: 'B', type: 'n8n-nodes-base.noOp', parameters: {}, position: [100, 0] },
		],
		connections: {
			A: { main: [[{ node: 'B', type: 'main', index: 0 }]] },
			B: { main: [[{ node: 'A', type: 'main', index: 0 }]] },
		},
		settings: { executionOrder: 'v1' },
		meta: { preserve: true },
	};
	const expected = validateGitOpsWorkflow(source).contentDigest;
	const yaml = serializeGitOpsArtifact(source, 'yaml'),
		ts = serializeGitOpsArtifact(source, 'typescript');
	assert.equal(validateGitOpsWorkflow(parse(yaml.artifact)).contentDigest, expected);
	assert.equal(parseGitOpsArtifact(yaml.artifact, 'yaml').contentDigest, expected);
	assert.equal(parseGitOpsArtifact(ts.artifact, 'typescript').contentDigest, expected);
	assert.throws(() => parseGitOpsArtifact(ts.artifact + '\nconsole.log(1)', 'typescript'));
}
console.log('100 complete real YAML and declarative TypeScript workflow round trips verified');
