import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const HITL_CHANNELS = ['slack', 'teams', 'r25_email', 'r40_plane', 'web'] as const;
export const HITL_PREVIEW_KINDS = [
	'email_draft',
	'sql_mutation',
	'invoice_amount',
	'pr_diff',
] as const;
export type CardChannel = (typeof HITL_CHANNELS)[number];
export type PreviewKind = (typeof HITL_PREVIEW_KINDS)[number];
export type CardAction = 'approve' | 'reject' | 'edit';
export interface CardBinding {
	id: string;
	tenantId: string;
	approvalId: string;
	approvalVersion: number;
	recipientActorId: string;
	channel: CardChannel;
	previewKind: PreviewKind;
	previewDigest: string;
	destinationRef: string;
	notBeforeMs: number;
	expiresAtMs: number;
	keyId: string;
}
export const previewDigest = (text: string) =>
	createHash('sha256').update(text, 'utf8').digest('hex');
function claims(b: CardBinding) {
	return JSON.stringify([
		'nrj8n-f54-v1',
		b.id,
		b.tenantId,
		b.approvalId,
		b.approvalVersion,
		b.recipientActorId,
		b.channel,
		b.previewKind,
		b.previewDigest,
		b.destinationRef,
		b.notBeforeMs,
		b.expiresAtMs,
		b.keyId,
	]);
}
function mac(b: CardBinding, key: Buffer) {
	if (key.length < 32) throw new Error('Approval card key is too short.');
	return createHmac('sha256', key).update(claims(b), 'utf8').digest('hex');
}
export function signApprovalCard(b: CardBinding, key: Buffer) {
	return b.id + '.' + mac(b, key);
}
export function verifyApprovalCard(
	token: string,
	b: CardBinding,
	key: Buffer,
	actor: { tenantId: string; actorId: string },
	channel: CardChannel,
	nowMs: number,
) {
	if (
		!/^[a-f0-9-]{36}\.[a-f0-9]{64}$/.test(token) ||
		token.slice(0, 36) !== b.id ||
		actor.tenantId !== b.tenantId ||
		actor.actorId !== b.recipientActorId ||
		channel !== b.channel ||
		!Number.isSafeInteger(nowMs) ||
		nowMs < b.notBeforeMs ||
		nowMs >= b.expiresAtMs ||
		!timingSafeEqual(Buffer.from(token.slice(37), 'hex'), Buffer.from(mac(b, key), 'hex'))
	) {
		throw new Error('Approval card scope, signature or expiry rejected.');
	}
}
const actionNames = ['approve', 'edit', 'reject'] as const;
const labels = { approve: 'Approve', edit: 'Request edit', reject: 'Reject' };
function chunks(s: string) {
	const chars = Array.from(s),
		out: string[] = [];
	for (let i = 0; i < chars.length; i += 1000) out.push(chars.slice(i, i + 1000).join(''));
	return out;
}
/** Only provider-approved DLP-safe exact preview; no HTML or caller URLs.
 * Edits request a new draft and never authorize the original action. */
export function renderApprovalCard(b: CardBinding, preview: string, token: string) {
	if (preview.length < 4 || preview.length > 8000 || previewDigest(preview) !== b.previewDigest)
		throw new Error('Approval preview changed.');
	const actions = actionNames.map((action) => ({ action, label: labels[action], token }));
	if (b.channel === 'slack') {
		return {
			channel: b.channel,
			blocks: [
				{ type: 'header', text: { type: 'plain_text', text: 'Review ' + b.previewKind } },
				...chunks(preview).map((text) => ({
					type: 'section',
					text: { type: 'plain_text', text, emoji: false },
				})),
				{
					type: 'actions',
					elements: actions.map((a) => ({
						type: 'button',
						action_id: 'nrj8n_' + a.action,
						text: { type: 'plain_text', text: a.label },
						value: a.token,
					})),
				},
			],
		};
	}
	if (b.channel === 'teams') {
		return {
			channel: b.channel,
			card: {
				$schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
				type: 'AdaptiveCard',
				version: '1.2',
				body: [
					{ type: 'TextBlock', text: 'Review ' + b.previewKind, weight: 'Bolder', wrap: true },
					...chunks(preview).map((text) => ({
						type: 'TextBlock',
						text: Array.from(text, (ch) =>
							'\\`*_{}[]()<>#.!|~-'.includes(ch) ? '\\' + ch : ch,
						).join(''),
						wrap: true,
					})),
				],
				actions: actions.map((a) => ({
					type: 'Action.Submit',
					title: a.label,
					data: { action: a.action, token: a.token },
				})),
			},
		};
	}
	return { channel: b.channel, title: 'Review ' + b.previewKind, plainText: preview, actions };
}
