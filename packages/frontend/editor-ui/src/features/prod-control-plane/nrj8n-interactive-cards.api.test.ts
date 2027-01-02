import { parseCardPage, parseCardReview, canConfirmCard } from './nrj8n-interactive-cards.api';
const id = '4fd585fa-f535-4e1c-9f76-7fdcf8635d9a',
	summary = {
		cardId: id,
		approvalId: 'approval-one',
		approvalVersion: 1,
		previewKind: 'invoice_amount' as const,
		expiresAtMs: 2000,
	},
	token = id + '.' + 'a'.repeat(64);
const rendered = {
	channel: 'web',
	title: 'Review invoice',
	plainText: 'Invoice amount 100',
	actions: ['approve', 'edit', 'reject'].map((action) => ({ action, token })),
};
describe('assigned interactive web card', () => {
	it('rejects unscoped or changed preview metadata, duplicate actions and mismatched token', () => {
		expect(
			parseCardPage({ items: [{ ...summary, token }], nextCursor: null }).items[0],
		).not.toHaveProperty('token');
		expect(() => parseCardReview({ ...summary, approvalVersion: 2, rendered }, summary)).toThrow();
		expect(() =>
			parseCardReview({ ...summary, rendered: { ...rendered, channel: 'slack' } }, summary),
		).toThrow();
		expect(() =>
			parseCardReview(
				{
					...summary,
					rendered: {
						...rendered,
						actions: [rendered.actions[0], rendered.actions[0], rendered.actions[2]],
					},
				},
				summary,
			),
		).toThrow();
		expect(() =>
			parseCardReview(
				{
					...summary,
					rendered: {
						...rendered,
						actions: rendered.actions.map((a, i) => ({ ...a, token: i ? 'wrong' : token })),
					},
				},
				summary,
			),
		).toThrow();
	});
	it('requires explicit edit text and current expiry; approvals cannot carry an edit', () => {
		const review = parseCardReview({ ...summary, rendered }, summary);
		expect(canConfirmCard(review, 'approve', '', 1999)).toBe(true);
		expect(canConfirmCard(review, 'approve', 'new content', 1999)).toBe(false);
		expect(canConfirmCard(review, 'edit', '', 1999)).toBe(false);
		expect(canConfirmCard(review, 'edit', 'check amount', 1999)).toBe(true);
		expect(canConfirmCard(review, 'reject', '', 2000)).toBe(false);
	});
});
