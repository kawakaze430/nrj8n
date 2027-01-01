import {
	compileTypedMcpContract,
	discoverBoundedMcpTools,
	validateTypedMcpEndpoint,
} from 'n8n-core';
import type { ILoadOptionsFunctions, INodePropertyOptions } from 'n8n-workflow';
import { NodeOperationError } from 'n8n-workflow';
import {
	isMcpOAuth2Authentication,
	type McpAuthenticationOption,
	type McpServerTransport,
} from '../shared/types';
import { connectMcpClientForCredential, mapToNodeOperationError } from '../shared/utils';

export async function getTypedContractDigest(
	this: ILoadOptionsFunctions,
): Promise<INodePropertyOptions[]> {
	const node = this.getNode(),
		toolId = this.getNodeParameter('tool', 0, { extractValue: true }) as string;
	const authentication = this.getNodeParameter('authentication') as McpAuthenticationOption;
	if (!isMcpOAuth2Authentication(authentication))
		throw new NodeOperationError(node, 'Typed MCP requires an OAuth2 credential.');
	const endpointUrl = this.getNodeParameter('endpointUrl') as string,
		serverTransport = this.getNodeParameter('serverTransport') as McpServerTransport;
	validateTypedMcpEndpoint(endpointUrl);
	const client = await connectMcpClientForCredential(this, {
		authentication,
		serverTransport,
		endpointUrl,
		surface: 'Typed MCP Client',
	});
	if (!client.ok) throw mapToNodeOperationError(node, client.error);
	try {
		const tools = await discoverBoundedMcpTools(
				async (cursor) => await client.result.listTools({ cursor }),
			),
			matches = tools.filter((t) => t.name === toolId);
		if (matches.length !== 1)
			throw new NodeOperationError(node, 'Typed MCP tool missing or ambiguous.');
		const contract = compileTypedMcpContract(matches[0]);
		return [
			{
				name: 'Validated schema ' + contract.contractDigest.slice(0, 12),
				value: contract.contractDigest,
			},
		];
	} finally {
		await client.result.close();
	}
}
