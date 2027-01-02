import { spawn } from 'node:child_process';
import { inspectNormalizedPng, parseTesseractTsv } from './r03-f30-ocr-protocol';
/** Native CPU path: only a bounded, trusted R43 normalized raster, no caller
 * paths/commands/flags, no shell or credential-bearing environment. The host
 * must deploy this adapter in its isolated raster/OCR worker. */
export class TesseractCpuAdapter {
	private active = 0;
	constructor(private readonly executable = 'tesseract') {
		if (!executable || executable.includes('\0'))
			throw Error('Missing configured Tesseract binary.');
	}
	async recognize(bytes: Buffer, page: number, expectedDigest: string, signal?: AbortSignal) {
		const raster = inspectNormalizedPng(bytes);
		if (raster.digest !== expectedDigest || signal?.aborted)
			throw Error('OCR raster digest mismatch or cancellation.');
		if (this.active >= 4) throw Error('OCR worker capacity exhausted.');
		this.active++;
		const started = performance.now();
		const stdout = await new Promise<Buffer>((resolve, reject) => {
			let child: ReturnType<typeof spawn>;
			try {
				child = spawn(this.executable, ['stdin', 'stdout', '-l', 'eng', '--psm', '6', 'tsv'], {
					shell: false,
					stdio: ['pipe', 'pipe', 'pipe'],
					env: { PATH: process.env.PATH ?? '', LANG: 'C.UTF-8', OMP_THREAD_LIMIT: '1' },
				});
			} catch {
				this.active--;
				reject(Error('CPU OCR process unavailable.'));
				return;
			}
			let settled = false,
				size = 0;
			const chunks: Buffer[] = [];
			const fail = () => {
				if (!settled) {
					settled = true;
					child.kill('SIGKILL');
					reject(Error('CPU OCR process failed, exceeded bounds or cancelled.'));
				}
			};
			const timer = setTimeout(fail, 10000);
			signal?.addEventListener('abort', fail, { once: true });
			child.on('error', fail);
			child.stdin?.on('error', fail);
			child.stdout?.on('data', (data: Buffer) => {
				if (settled) return;
				size += data.length;
				if (size > 2 * 1024 * 1024) {
					fail();
					return;
				}
				chunks.push(data);
			});
			child.stderr?.resume();
			child.on('close', (code) => {
				clearTimeout(timer);
				signal?.removeEventListener('abort', fail);
				this.active--;
				if (settled) return;
				settled = true;
				if (code !== 0) {
					reject(Error('Tesseract failed.'));
					return;
				}
				resolve(Buffer.concat(chunks));
			});
			if (signal?.aborted) fail();
			else child.stdin?.end(bytes);
		});
		const words = parseTesseractTsv(
			new TextDecoder('utf-8', { fatal: true }).decode(stdout),
			raster.width,
			raster.height,
			page,
		);
		return {
			engine: 'tesseract-cpu' as const,
			page,
			width: raster.width,
			height: raster.height,
			rasterDigest: raster.digest,
			words,
			observedMs: performance.now() - started,
		};
	}
}
