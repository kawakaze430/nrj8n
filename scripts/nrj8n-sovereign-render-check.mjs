import { readFileSync } from 'node:fs';
import { parseAllDocuments } from 'yaml';
import {
	validateRenderedCompose,
	validateRenderedKubernetes,
} from '../packages/core/dist/prod-batch-7/features/r03-f31-bundle-protocol.js';
const [composePath, kubePath] = process.argv.slice(2);
if (!composePath || !kubePath) throw Error('Provide rendered Compose JSON and Kubernetes YAML.');
const manifest = {
	releaseName: 'nrj8n',
	namespace: 'sovereign-test',
	images: [
		{ role: 'n8n', reference: 'registry.internal:5000/nrj8n/n8n@sha256:' + 'a'.repeat(64) },
		{
			role: 'postgres',
			reference: 'registry.internal:5000/library/postgres@sha256:' + 'b'.repeat(64),
		},
	],
};
const docs = parseAllDocuments(readFileSync(kubePath, 'utf8'));
if (docs.some((d) => d.errors.length)) throw Error('Helm emitted invalid YAML.');
validateRenderedCompose(JSON.parse(readFileSync(composePath, 'utf8')), manifest);
validateRenderedKubernetes(docs.map((d) => d.toJS()).filter(Boolean), manifest);
console.log(
	'Rendered pinned local images, rootless workloads, internal networking and default-deny policies verified.',
);
