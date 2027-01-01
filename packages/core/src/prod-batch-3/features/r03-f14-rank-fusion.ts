export type RankedCandidate = { documentId: string; revision: string };
export type FusedCandidate = RankedCandidate & {
	score: number;
	lexicalRank: number | null;
	vectorRank: number | null;
};
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const identity = (c: RankedCandidate) => JSON.stringify([c.documentId, c.revision]);
export function computeReciprocalRankFusion(
	lexicalRank: number | null,
	vectorRank: number | null,
	k = 60,
	lexicalWeight = 1,
	vectorWeight = 1,
) {
	if (
		!Number.isSafeInteger(k) ||
		k < 0 ||
		k > 1000 ||
		!Number.isFinite(lexicalWeight) ||
		!Number.isFinite(vectorWeight) ||
		lexicalWeight < 0 ||
		vectorWeight < 0 ||
		lexicalWeight + vectorWeight <= 0
	)
		throw new RangeError('Invalid RRF weights.');
	for (const rank of [lexicalRank, vectorRank])
		if (rank !== null && (!Number.isSafeInteger(rank) || rank < 1 || rank > 1000))
			throw new RangeError('Invalid rank.');
	return (
		(lexicalRank === null ? 0 : lexicalWeight / (k + lexicalRank)) +
		(vectorRank === null ? 0 : vectorWeight / (k + vectorRank))
	);
}
function uniqueRanked(list: RankedCandidate[], maximum = 200) {
	if (!Array.isArray(list) || list.length > maximum)
		throw new TypeError('Invalid ranked result bounds.');
	const seen = new Set<string>(),
		result: RankedCandidate[] = [];
	for (const c of list) {
		if (!c || !ref(c.documentId) || !ref(c.revision))
			throw new TypeError('Malformed ranked identity.');
		const id = identity(c);
		if (!seen.has(id)) {
			seen.add(id);
			result.push({ documentId: c.documentId, revision: c.revision });
		}
	}
	return result;
}
/** Rank only authorized candidates and compress ranks after ACL filtering;
 * hidden documents never affect score or expose result counts. */
export function fuseAuthorizedRanks(
	lexical: RankedCandidate[],
	vector: RankedCandidate[],
	allowed: RankedCandidate[],
	limit: number,
	lexicalWeight = 1,
	vectorWeight = 1,
): FusedCandidate[] {
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50)
		throw new RangeError('Invalid search limit.');
	const l = uniqueRanked(lexical),
		v = uniqueRanked(vector),
		permitted = new Set(uniqueRanked(allowed, 400).map(identity));
	const rows = new Map<string, FusedCandidate>();
	for (const [kind, list] of [
		['lexical', l],
		['vector', v],
	] as const) {
		let rank = 0;
		for (const item of list) {
			const id = identity(item);
			if (!permitted.has(id)) continue;
			rank++;
			const row = rows.get(id) ?? { ...item, score: 0, lexicalRank: null, vectorRank: null };
			if (kind === 'lexical') row.lexicalRank = rank;
			else row.vectorRank = rank;
			rows.set(id, row);
		}
	}
	for (const r of rows.values())
		r.score = computeReciprocalRankFusion(
			r.lexicalRank,
			r.vectorRank,
			60,
			lexicalWeight,
			vectorWeight,
		);
	return [...rows.values()]
		.filter((r) => r.score > 0)
		.sort(
			(a, b) =>
				b.score - a.score || (identity(a) < identity(b) ? -1 : identity(a) > identity(b) ? 1 : 0),
		)
		.slice(0, limit);
}
