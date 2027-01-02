import { createHash } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export type NeuralOcrEngine = 'tesseract-cpu' | 'paddle-ocr' | 'surya-layout' | 'minicpm-v';
export interface PixelWord {
	text: string;
	left: number;
	top: number;
	width: number;
	height: number;
	confidence: number;
}
export interface WordBBox {
	page: number;
	text: string;
	x: number;
	y: number;
	w: number;
	h: number;
	confidence: number;
}
export const ocrDigest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
export const ocrScopeDigest = (value: unknown) =>
	ocrDigest(Buffer.from(canonicalNrj8nJson(value), 'utf8'));
export function inspectNormalizedPng(bytes: Buffer) {
	if (
		!Buffer.isBuffer(bytes) ||
		bytes.length < 33 ||
		bytes.length > 8 * 1024 * 1024 ||
		bytes.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a' ||
		bytes.readUInt32BE(8) !== 13 ||
		bytes.subarray(12, 16).toString('ascii') !== 'IHDR'
	)
		throw Error('Expected bounded R43 normalized PNG raster.');
	const width = bytes.readUInt32BE(16),
		height = bytes.readUInt32BE(20);
	if (
		width < 1 ||
		height < 1 ||
		width > 4096 ||
		height > 4096 ||
		width * height > 12000000 ||
		bytes[24] !== 8 ||
		![0, 2, 4, 6].includes(bytes[25]) ||
		bytes[26] !== 0 ||
		bytes[27] !== 0 ||
		bytes[28] !== 0
	)
		throw Error('Unsupported raster dimensions or format.');
	return { width, height, digest: ocrDigest(bytes) };
}
const hasControl = (value: string) =>
	[...value].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127);
export function normalizeOcrWords(
	page: number,
	width: number,
	height: number,
	words: ReadonlyArray<PixelWord>,
): WordBBox[] {
	if (
		!Number.isSafeInteger(page) ||
		page < 1 ||
		page > 500 ||
		!Number.isSafeInteger(width) ||
		!Number.isSafeInteger(height) ||
		width < 1 ||
		height < 1 ||
		width > 4096 ||
		height > 4096 ||
		!Array.isArray(words) ||
		words.length > 5000
	)
		throw Error('Invalid OCR page scope.');
	let bytes = 0;
	return words.map((w) => {
		if (
			!w ||
			Object.keys(w).sort().join(',') !== 'confidence,height,left,text,top,width' ||
			typeof w.text !== 'string' ||
			!w.text.trim() ||
			w.text.length > 256 ||
			hasControl(w.text) ||
			![w.left, w.top, w.width, w.height].every(Number.isSafeInteger) ||
			w.left < 0 ||
			w.top < 0 ||
			w.width < 1 ||
			w.height < 1 ||
			w.left + w.width > width ||
			w.top + w.height > height ||
			!Number.isFinite(w.confidence) ||
			w.confidence < 0 ||
			w.confidence > 1
		)
			throw Error('Invalid OCR pixel word or confidence.');
		bytes += Buffer.byteLength(w.text);
		if (bytes > 262144) throw RangeError('OCR text limit exceeded.');
		return {
			page,
			text: w.text,
			x: w.left / width,
			y: w.top / height,
			w: w.width / width,
			h: w.height / height,
			confidence: w.confidence,
		};
	});
}
export function meanOcrConfidence(words: ReadonlyArray<WordBBox>) {
	return words.length ? words.reduce((sum, w) => sum + w.confidence, 0) / words.length : 0;
}
export function selectConfidenceRoutedEngine(
	confidence: number,
	complex: boolean,
): NeuralOcrEngine {
	if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1)
		throw RangeError('Invalid observed OCR confidence.');
	if (confidence < 0.65) return 'minicpm-v';
	if (complex) return 'surya-layout';
	if (confidence < 0.82) return 'paddle-ocr';
	return 'tesseract-cpu';
}
function escapeCell(cell: string) {
	if (typeof cell !== 'string' || cell.length > 256) throw RangeError('Invalid table cell.');
	return [...cell]
		.map((c) => (c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 ? ' ' : c))
		.join('')
		.replaceAll('&', '&amp;')
		.replaceAll('<', '&lt;')
		.replaceAll('>', '&gt;')
		.replaceAll('\\', '\\\\')
		.replaceAll('|', '\\|')
		.replaceAll(String.fromCharCode(96), '&#96;')
		.replaceAll('[', '&#91;')
		.replaceAll(']', '&#93;')
		.replaceAll('(', '&#40;')
		.replaceAll(')', '&#41;')
		.replaceAll('*', '&#42;')
		.replaceAll('_', '&#95;')
		.replaceAll('!', '&#33;')
		.trim();
}
export function formatMarkdownTable(rows: ReadonlyArray<readonly string[]>) {
	if (rows.length === 0) return '';
	if (rows.length > 100) throw RangeError('OCR table row limit.');
	const cols = rows[0].length;
	if (cols < 1 || cols > 20 || rows.some((r) => r.length !== cols))
		throw Error('OCR table must be rectangular.');
	const row = (r: readonly string[]) => '| ' + r.map(escapeCell).join(' | ') + ' |';
	const output = [
		row(rows[0]),
		row(Array.from({ length: cols }, () => '---')),
		...rows.slice(1).map(row),
	].join('\n');
	if (Buffer.byteLength(output) > 65536) throw RangeError('OCR Markdown table exceeds bound.');
	return output;
}
const header =
	'level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext';
export function parseTesseractTsv(tsv: string, width: number, height: number, page: number) {
	if (Buffer.byteLength(tsv) > 2 * 1024 * 1024) throw RangeError('Tesseract TSV limit.');
	const lines = tsv.replaceAll('\r\n', '\n').split('\n');
	if (lines.shift() !== header) throw Error('Invalid Tesseract TSV header.');
	const words: PixelWord[] = [];
	for (const line of lines) {
		if (!line) continue;
		const fields = line.split('\t');
		if (fields.length !== 12) throw Error('Invalid TSV column count.');
		if (!/^[1-5]$/.test(fields[0])) throw Error('Invalid TSV level.');
		if (fields[0] !== '5') continue;
		if (
			!fields.slice(1, 10).every((v) => /^\d+$/.test(v)) ||
			fields[1] !== '1' ||
			!/^\d+(?:\.\d+)?$/.test(fields[10])
		)
			throw Error('Invalid word geometry or confidence.');
		words.push({
			text: fields[11],
			left: Number(fields[6]),
			top: Number(fields[7]),
			width: Number(fields[8]),
			height: Number(fields[9]),
			confidence: Number(fields[10]) / 100,
		});
		if (words.length > 5000) throw RangeError('OCR word limit.');
	}
	return normalizeOcrWords(page, width, height, words);
}

export interface CpuOcrPage {
	engine: 'tesseract-cpu';
	page: number;
	width: number;
	height: number;
	rasterDigest: string;
	words: WordBBox[];
	observedMs: number;
}
export interface NeuralOcrPage {
	engine: Exclude<NeuralOcrEngine, 'tesseract-cpu'>;
	binding: string;
	page: number;
	width: number;
	height: number;
	rasterDigest: string;
	words: PixelWord[];
	tableRows: string[][];
}
export function routeVerifiedOcrPage(
	cpu: CpuOcrPage,
	complex: boolean,
	binding: string,
	enhanced: NeuralOcrPage | null,
) {
	const initialConfidence = meanOcrConfidence(cpu.words),
		selectedEngine = selectConfidenceRoutedEngine(initialConfidence, complex);
	if (!Number.isFinite(cpu.observedMs) || cpu.observedMs <= 0)
		throw Error('Missing measured CPU OCR latency.');
	if (enhanced) {
		if (
			selectedEngine === 'tesseract-cpu' ||
			enhanced.engine !== selectedEngine ||
			enhanced.binding !== binding ||
			enhanced.page !== cpu.page ||
			enhanced.width !== cpu.width ||
			enhanced.height !== cpu.height ||
			enhanced.rasterDigest !== cpu.rasterDigest
		)
			throw Error('Neural page scope or routing mismatch.');
		const words = normalizeOcrWords(enhanced.page, enhanced.width, enhanced.height, enhanced.words),
			confidence = meanOcrConfidence(words);
		return {
			selectedEngine,
			executedEngine: enhanced.engine,
			words,
			confidence,
			markdownTable: formatMarkdownTable(enhanced.tableRows),
			reviewStatus: confidence < 0.65 ? 'quarantined' : 'pending',
			degraded: false,
			initialConfidence,
			cpuObservedMs: cpu.observedMs,
		};
	}
	return {
		selectedEngine,
		executedEngine: cpu.engine,
		words: cpu.words,
		confidence: initialConfidence,
		markdownTable: '',
		reviewStatus: initialConfidence < 0.65 ? 'quarantined' : 'pending',
		degraded: selectedEngine !== 'tesseract-cpu',
		initialConfidence,
		cpuObservedMs: cpu.observedMs,
	};
}
