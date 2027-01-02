import {
	canonicalOfflineJson,
	canonicalOfflineMutation,
	validateOfflineMutation,
	validateOfflineReceipt,
	validateOfflineScope,
	type OfflineDeviceScope,
	type OfflineDraftMutation,
	type OfflineMutationReceipt,
} from 'n8n-workflow';
const DB = 'nrj8n-offline-f34-v1';
const enc = new TextEncoder();
type Meta = { scope: string; nextSeq: number; ackedSeq: number };
type Stored = {
	key: string;
	scope: string;
	sequence: number;
	mutationId: string;
	digest: string;
	iv: ArrayBuffer;
	ciphertext: ArrayBuffer | null;
	opfsName: string | null;
};
export interface QueuedOfflineMutation {
	mutation: OfflineDraftMutation;
	digest: string;
}
export interface OfflineTransport {
	submit(request: {
		deviceRef: string;
		idempotencyKey: string;
		mutations: QueuedOfflineMutation[];
	}): Promise<{ acceptedThrough: number; serverCursor: number; receipts: unknown[] }>;
}
const sha = async (text: string) =>
	Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(text))), (b) =>
		b.toString(16).padStart(2, '0'),
	).join('');
const idFor = (scope: string, seq: number) => scope + ':' + String(seq).padStart(16, '0');
const aad = (scope: string, sequence: number, mutationId: string, digest: string) =>
	enc.encode(canonicalOfflineJson({ scope, sequence, mutationId, digest }));
async function request<T>(r: IDBRequest<T>) {
	return await new Promise<T>((resolve, reject) => {
		r.onsuccess = () => resolve(r.result);
		r.onerror = () => reject(r.error ?? Error('Offline storage request failed.'));
	});
}
async function completed(tx: IDBTransaction) {
	return await new Promise<void>((resolve, reject) => {
		tx.oncomplete = () => resolve();
		tx.onabort = () => reject(tx.error ?? Error('Offline transaction aborted.'));
		tx.onerror = () => reject(tx.error ?? Error('Offline transaction failed.'));
	});
}
async function openDb(factory: IDBFactory) {
	return await new Promise<IDBDatabase>((resolve, reject) => {
		const r = factory.open(DB, 1);
		r.onupgradeneeded = () => {
			const db = r.result;
			if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta', { keyPath: 'scope' });
			if (!db.objectStoreNames.contains('queue')) {
				const store = db.createObjectStore('queue', { keyPath: 'key' });
				store.createIndex('scope', 'scope');
				store.createIndex('mutation', ['scope', 'mutationId'], { unique: true });
			}
		};
		r.onsuccess = () => resolve(r.result);
		r.onerror = () => reject(r.error ?? Error('Offline database open failed.'));
		r.onblocked = () => reject(Error('Offline database blocked by another version.'));
	});
}
export async function encryptOfflineMutation(
	scope: string,
	key: CryptoKey,
	mutation: OfflineDraftMutation,
) {
	const text = canonicalOfflineMutation(mutation),
		digest = await sha(text),
		iv = crypto.getRandomValues(new Uint8Array(12)),
		ciphertext = await crypto.subtle.encrypt(
			{
				name: 'AES-GCM',
				iv,
				additionalData: aad(scope, mutation.sequence, mutation.mutationId, digest),
			},
			key,
			enc.encode(text),
		);
	return { digest, iv: iv.buffer, ciphertext };
}
export async function decryptOfflineMutation(
	scope: string,
	key: CryptoKey,
	row: Pick<Stored, 'sequence' | 'mutationId' | 'digest' | 'iv'>,
	ciphertext: ArrayBuffer,
) {
	const decoded = await crypto.subtle.decrypt(
			{
				name: 'AES-GCM',
				iv: new Uint8Array(row.iv),
				additionalData: aad(scope, row.sequence, row.mutationId, row.digest),
			},
			key,
			ciphertext,
		),
		text = new TextDecoder('utf-8', { fatal: true }).decode(decoded),
		mutation = validateOfflineMutation(JSON.parse(text));
	if (
		mutation.sequence !== row.sequence ||
		mutation.mutationId !== row.mutationId ||
		canonicalOfflineMutation(mutation) !== text ||
		(await sha(text)) !== row.digest
	)
		throw Error('Encrypted offline record integrity mismatch.');
	return { mutation, digest: row.digest };
}
export class OfflineMutationQueue {
	private constructor(
		private readonly db: IDBDatabase,
		private readonly scope: string,
		private readonly device: OfflineDeviceScope,
		private readonly key: CryptoKey,
		private readonly initialCursor: number,
		private readonly opfs: FileSystemDirectoryHandle | null,
	) {}
	static async open(
		raw: OfflineDeviceScope,
		key: CryptoKey,
		options: {
			initialCursor?: number;
			preferOpfs?: boolean;
			factory?: IDBFactory;
			opfsRoot?: FileSystemDirectoryHandle | null;
		} = {},
	) {
		const device = validateOfflineScope(raw),
			initial = options.initialCursor ?? 0;
		if (
			!Number.isSafeInteger(initial) ||
			initial < 0 ||
			key.extractable ||
			key.algorithm.name !== 'AES-GCM' ||
			(key.algorithm as AesKeyAlgorithm).length !== 256 ||
			!key.usages.includes('encrypt') ||
			!key.usages.includes('decrypt')
		)
			throw Error('Offline queue requires an unlocked nonextractable AES-256 device key.');
		const scope = await sha(canonicalOfflineJson(device));
		let opfs: FileSystemDirectoryHandle | null = null;
		if (options.preferOpfs) {
			try {
				const root = options.opfsRoot ?? (await navigator.storage.getDirectory());
				const dir = await root.getDirectoryHandle('nrj8n-offline', { create: true });
				opfs = await dir.getDirectoryHandle(scope, { create: true });
			} catch {
				/* IndexedDB ciphertext fallback */
			}
		}
		const queue = new OfflineMutationQueue(
			await openDb(options.factory ?? indexedDB),
			scope,
			device,
			key,
			initial,
			opfs,
		);
		const state = await queue.state();
		if (options.initialCursor !== undefined && state.meta.ackedSeq > initial) {
			queue.close();
			throw Error('Server cursor regressed; recover device state before syncing.');
		}
		return queue;
	}
	get storageEngine() {
		return this.opfs ? 'opfs' : 'indexeddb';
	}
	private defaultMeta(): Meta {
		return { scope: this.scope, nextSeq: this.initialCursor, ackedSeq: this.initialCursor };
	}
	private async state() {
		const tx = this.db.transaction(['meta', 'queue'], 'readonly'),
			done = completed(tx),
			metaPromise = request<Meta | undefined>(tx.objectStore('meta').get(this.scope)),
			rowsPromise = request<Stored[]>(tx.objectStore('queue').index('scope').getAll(this.scope));
		const [meta, rows] = await Promise.all([metaPromise, rowsPromise]);
		await done;
		const m = meta ?? this.defaultMeta();
		if (
			!Number.isSafeInteger(m.nextSeq) ||
			!Number.isSafeInteger(m.ackedSeq) ||
			m.ackedSeq < 0 ||
			m.nextSeq < m.ackedSeq ||
			m.nextSeq - m.ackedSeq !== rows.length ||
			rows.length > 500
		)
			throw Error('Offline queue metadata mismatch; retain records for recovery.');
		return { meta: m, rows: rows.sort((a, b) => a.sequence - b.sequence) };
	}
	private async fileWrite(bytes: ArrayBuffer) {
		if (!this.opfs) return null;
		const name = crypto.randomUUID() + '.enc';
		try {
			const handle = await this.opfs.getFileHandle(name, { create: true }),
				writer = await handle.createWritable();
			try {
				await writer.write(bytes);
				await writer.close();
			} catch (e) {
				await writer.abort().catch(() => {});
				throw e;
			}
			return name;
		} catch {
			await this.opfs.removeEntry(name).catch(() => {});
			return null;
		}
	}
	private async fileDelete(name: string | null) {
		if (this.opfs && name) await this.opfs.removeEntry(name).catch(() => {});
	}
	private async commit(row: Stored, expected: number) {
		return await new Promise<boolean>((resolve, reject) => {
			const tx = this.db.transaction(['meta', 'queue'], 'readwrite'),
				meta = tx.objectStore('meta'),
				q = tx.objectStore('queue');
			let conflict = false;
			tx.oncomplete = () => resolve(true);
			tx.onabort = () => {
				if (conflict) resolve(false);
				else reject(tx.error ?? Error('Offline queue write aborted.'));
			};
			tx.onerror = () => {};
			const read = meta.get(this.scope);
			read.onsuccess = () => {
				const current = (read.result as Meta | undefined) ?? this.defaultMeta();
				if (current.nextSeq !== expected) {
					conflict = true;
					tx.abort();
					return;
				}
				q.add(row);
				meta.put({ ...current, nextSeq: row.sequence });
			};
		});
	}
	async enqueue(
		input: Omit<OfflineDraftMutation, 'sequence' | 'mutationId'> & { mutationId?: string },
	) {
		const mutationId = input.mutationId ?? crypto.randomUUID();
		for (let attempt = 0; attempt < 8; attempt++) {
			const { meta } = await this.state();
			if (meta.nextSeq - meta.ackedSeq >= 500) throw Error('Offline queue is full.');
			const mutation = validateOfflineMutation({
					...input,
					mutationId,
					sequence: meta.nextSeq + 1,
				}),
				sealed = await encryptOfflineMutation(this.scope, this.key, mutation),
				name = await this.fileWrite(sealed.ciphertext);
			const row: Stored = {
				key: idFor(this.scope, mutation.sequence),
				scope: this.scope,
				sequence: mutation.sequence,
				mutationId,
				digest: sealed.digest,
				iv: sealed.iv,
				ciphertext: name ? null : sealed.ciphertext,
				opfsName: name,
			};
			try {
				if (await this.commit(row, meta.nextSeq))
					return { sequence: row.sequence, mutationId, digest: row.digest };
			} catch (e) {
				await this.fileDelete(name);
				throw e;
			}
			await this.fileDelete(name);
		}
		throw Error('Concurrent offline queue writes; retry.');
	}
	async pending(limit = 50): Promise<QueuedOfflineMutation[]> {
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50)
			throw Error('Invalid offline batch size.');
		const { meta, rows } = await this.state(),
			batch: QueuedOfflineMutation[] = [];
		let bytes = 0;
		for (const [index, row] of rows.slice(0, limit).entries()) {
			if (row.sequence !== meta.ackedSeq + index + 1)
				throw Error('Offline queue gap; retain encrypted records for repair.');
			let ciphertext = row.ciphertext;
			if (row.opfsName) {
				if (!this.opfs) throw Error('Encrypted OPFS data unavailable; queue retained.');
				ciphertext = await (
					await (await this.opfs.getFileHandle(row.opfsName)).getFile()
				).arrayBuffer();
			}
			if (!ciphertext) throw Error('Encrypted queue record missing; queue retained.');
			const item = await decryptOfflineMutation(this.scope, this.key, row, ciphertext);
			bytes += enc.encode(canonicalOfflineMutation(item.mutation)).length;
			if (bytes > 524288) break;
			batch.push(item);
		}
		if (!batch.length && rows.length) throw Error('Offline queue cannot form a bounded batch.');
		return batch;
	}
	private async acknowledge(batch: QueuedOfflineMutation[], receipt: OfflineMutationReceipt[]) {
		return await new Promise<string[]>((resolve, reject) => {
			const tx = this.db.transaction(['meta', 'queue'], 'readwrite'),
				meta = tx.objectStore('meta'),
				q = tx.objectStore('queue');
			const files: string[] = [];
			let error: Error | undefined;
			tx.oncomplete = () => resolve(files);
			tx.onabort = () => reject(error ?? tx.error ?? Error('Offline acknowledgement aborted.'));
			tx.onerror = () => {};
			const get = meta.get(this.scope);
			get.onsuccess = () => {
				const current = (get.result as Meta | undefined) ?? this.defaultMeta(),
					last = receipt[receipt.length - 1].sequence;
				if (current.ackedSeq >= last) return;
				if (current.ackedSeq !== batch[0].mutation.sequence - 1) {
					error = Error('Concurrent acknowledgement; retry.');
					tx.abort();
					return;
				}
				const rows = q.index('scope').getAll(this.scope);
				rows.onsuccess = () => {
					const all = new Map((rows.result as Stored[]).map((r) => [r.sequence, r]));
					for (const r of receipt) {
						const row = all.get(r.sequence);
						if (!row || row.mutationId !== r.mutationId || row.digest !== r.digest) {
							error = Error('Acknowledged offline identity changed.');
							tx.abort();
							return;
						}
						if (row.opfsName) files.push(row.opfsName);
						q.delete(row.key);
					}
					meta.put({ ...current, ackedSeq: last });
				};
			};
		});
	}
	async flush(transport: OfflineTransport) {
		const batch = await this.pending();
		if (!batch.length) return { sent: 0 };
		const idempotencyKey = await sha(
			canonicalOfflineJson({
				scope: this.scope,
				entries: batch.map((e) => ({
					sequence: e.mutation.sequence,
					id: e.mutation.mutationId,
					digest: e.digest,
				})),
			}),
		);
		const response = await transport.submit({
			deviceRef: this.device.deviceRef,
			idempotencyKey,
			mutations: batch,
		});
		if (
			!Array.isArray(response.receipts) ||
			response.receipts.length !== batch.length ||
			response.acceptedThrough !== batch[batch.length - 1].mutation.sequence ||
			!Number.isSafeInteger(response.serverCursor) ||
			response.serverCursor < response.acceptedThrough
		)
			throw Error('Server did not acknowledge exact offline batch.');
		const receipts = response.receipts.map(validateOfflineReceipt);
		for (let i = 0; i < receipts.length; i++) {
			const expected = batch[i];
			if (
				receipts[i].sequence !== expected.mutation.sequence ||
				receipts[i].mutationId !== expected.mutation.mutationId ||
				receipts[i].digest !== expected.digest ||
				receipts[i].newRevision !== expected.mutation.expectedRevision + 1
			)
				throw Error('Mismatched offline mutation receipt.');
		}
		const files = await this.acknowledge(batch, receipts);
		for (const f of files) await this.fileDelete(f);
		return { sent: batch.length };
	}
	close() {
		this.db.close();
	}
}
