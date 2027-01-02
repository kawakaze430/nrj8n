import type { ICredentialType, INodeProperties } from 'n8n-workflow';
export class Nrj8nR15BrowserApi implements ICredentialType {
	name = 'nrj8nR15BrowserApi';
	displayName = 'NRJ8N R15 Native Browser Bridge';
	documentationUrl =
		'https://github.com/kawakaze430/nrj8n/blob/master/docs/nrj8n/f60-r15-browser-actuation.md';
	properties: INodeProperties[] = [
		{
			displayName: 'Native NRJ8N HTTPS Base URL',
			name: 'serviceUrl',
			type: 'string',
			default: '',
			required: true,
		},
		{
			displayName: 'Native Project ID',
			name: 'projectId',
			type: 'string',
			default: '',
			required: true,
		},
		{
			displayName: 'Scoped Native Node Token',
			name: 'token',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
		},
		{
			displayName: 'Native Callback Ed25519 Public Key (PEM)',
			name: 'callbackPublicKey',
			type: 'string',
			typeOptions: { rows: 4, password: true },
			default: '',
			required: true,
		},
	];
}
