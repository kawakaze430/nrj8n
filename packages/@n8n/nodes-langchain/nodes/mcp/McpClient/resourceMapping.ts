import {
	assertTypedMcpPin,
	compileTypedMcpContract,
	discoverBoundedMcpTools,
	validateTypedMcpEndpoint,
} from 'n8n-core';
import type { JSONSchema7 } from 'json-schema';
import type { ILoadOptionsFunctions, ResourceMapperFields } from 'n8n-workflow';
import { NodeOperationError } from 'n8n-workflow';

import { convertJsonSchemaToResourceMapperFields } from './utils';
import {
	isMcpOAuth2Authentication,
	type McpAuthenticationOption,
	type McpServerTransport,
} from '../shared/types';
import {
	connectMcpClientForCredential,
	getAllTools,
	mapToNodeOperationError,
} from '../shared/utils';

export async function getToolParameters(
	this: ILoadOptionsFunctions,
): Promise<ResourceMapperFields> {
	const toolId = this.getNodeParameter('tool', 0, {
		extractValue: true,
	}) as string;
	const authentication = this.getNodeParameter('authentication') as McpAuthenticationOption;
	const serverTransport = this.getNodeParameter('serverTransport') as McpServerTransport;
	const endpointUrl = this.getNodeParameter('endpointUrl') as string;
	const node = this.getNode();
	if (node.typeVersion >= 1.2) {
		if (!isMcpOAuth2Authentication(authentication))
			throw new NodeOperationError(node, 'Typed MCP requires an OAuth2 credential.');
		validateTypedMcpEndpoint(endpointUrl);
	}
	const client = await connectMcpClientForCredential(this, {
		authentication,
		serverTransport,
		endpointUrl,
		surface: 'MCP Client',
	});

	if (!client.ok) {
		throw mapToNodeOperationError(node, client.error);
	}

	try {
		const result =
			node.typeVersion >= 1.2
				? await discoverBoundedMcpTools(async (cursor) => await client.result.listTools({ cursor }))
				: await getAllTools(client.result);
		const tool = result.find((tool) => tool.name === toolId);
		if (!tool) {
			throw new NodeOperationError(this.getNode(), 'Tool not found');
		}

		if (node.typeVersion >= 1.2) {
			if (result.filter((t) => t.name === toolId).length !== 1)
				throw new NodeOperationError(node, 'Typed MCP tool is ambiguous.');
			assertTypedMcpPin(
				compileTypedMcpContract(tool),
				this.getNodeParameter('typedContractDigest') as string,
			);
		}
		const fields = convertJsonSchemaToResourceMapperFields(tool.inputSchema as JSONSchema7);
		return {
			fields,
		};
	} finally {
		await client.result.close();
	}
}
