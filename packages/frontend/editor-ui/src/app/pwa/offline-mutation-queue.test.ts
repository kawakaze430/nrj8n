import { afterEach, describe, expect, it, vi } from 'vitest';
import { webcrypto } from 'node:crypto';
import { IDBFactory } from 'fake-indexeddb';
import {
	OfflineMutationQueue,
	encryptOfflineMutation,
	decryptOfflineMutation,
	type OfflineTransport,
} from './offline-mutation-queue';
const scope = {
	tenantId: 'tenant',
	actorId: 'owner',
	workspaceId: 'workspace',
	deviceRef: 'device',
};
const input = (expectedRevision: number, value: string) => ({
	kind: 'workflow-draft' as const,
	resourceRef: 'draft',
	expectedRevision,
	payload: { value },
});
const key = async () =>
	await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
function req<T>(r: IDBRequest<T>) {
	return new Promise<T>((resolve, reject) => {
		r.onsuccess = () => resolve(r.result);
		r.onerror = () => reject(r.error);
	});
}
function txDone(tx: IDBTransaction) {
	return new Promise<void>((resolve, reject) => {
		tx.oncomplete = () => resolve();
		tx.onabort = () => reject(tx.error);
	});
}
describe('F34 encrypted IndexedDB/OPFS mutation queue', () => {
	afterEach(() => vi.unstubAllGlobals());
	it('keeps only ciphertext, preserves queue on forged acknowledgement and isolates scopes', async () => {
		vi.stubGlobal('crypto', webcrypto);
		const factory = new IDBFactory(),
			secret = await key(),
			queue = await OfflineMutationQueue.open(scope, secret, { factory, initialCursor: 0 });
		await queue.enqueue(input(0, 'private draft one'));
		await queue.enqueue(input(1, 'private draft two'));
		const pending = await queue.pending();
		expect(pending).toHaveLength(2);
		expect(pending.map((x) => x.mutation.sequence)).toEqual([1, 2]);
		expect(pending[0].mutation.payload).toEqual({ value: 'private draft one' });
		const db = await req(factory.open('nrj8n-offline-f34-v1', 1)),
			tx = db.transaction('queue', 'readonly'),
			done = txDone(tx),
			rows = await req(tx.objectStore('queue').getAll());
		await done;
		expect(JSON.stringify(rows)).not.toContain('private draft');
		expect(Object.prototype.toString.call(rows[0].ciphertext)).toBe('[object ArrayBuffer]');
		expect(rows[0].payload).toBeUndefined();
		db.close();
		const bad: OfflineTransport = {
			submit: async (r) =>
				await Promise.resolve({
					acceptedThrough: 2,
					serverCursor: 2,
					receipts: r.mutations.map((x) => ({
						sequence: x.mutation.sequence,
						mutationId: x.mutation.mutationId,
						digest: '0'.repeat(64),
						newRevision: x.mutation.expectedRevision + 1,
					})),
				}),
		};
		await expect(queue.flush(bad)).rejects.toThrow('Mismatched');
		expect(await queue.pending()).toHaveLength(2);
		const other = await OfflineMutationQueue.open({ ...scope, actorId: 'other' }, secret, {
			factory,
		});
		expect(await other.pending()).toEqual([]);
		other.close();
		const good: OfflineTransport = {
			submit: (r) =>
				Promise.resolve({
					acceptedThrough: r.mutations[r.mutations.length - 1].mutation.sequence,
					serverCursor: 2,
					receipts: r.mutations.map((x) => ({
						sequence: x.mutation.sequence,
						mutationId: x.mutation.mutationId,
						digest: x.digest,
						newRevision: x.mutation.expectedRevision + 1,
					})),
				}),
		};
		expect(await queue.flush(good)).toEqual({ sent: 2 });
		expect(await queue.pending()).toHaveLength(0);
		queue.close();
		const reopened = await OfflineMutationQueue.open(scope, secret, { factory });
		expect(await reopened.pending()).toHaveLength(0);
		expect((await reopened.enqueue(input(2, 'third'))).sequence).toBe(3);
		reopened.close();
	});
	it('allocates contiguous sequences across tabs and stores OPFS ciphertext with authenticated IndexedDB pointer', async () => {
		vi.stubGlobal('crypto', webcrypto);
		const factory = new IDBFactory(),
			secret = await key(),
			files = new Map<string, ArrayBuffer>();
		const fake: FileSystemDirectoryHandle = {
			getDirectoryHandle: async () => await Promise.resolve(fake),
			getFileHandle: async (name: string) =>
				await Promise.resolve({
					createWritable: async () =>
						await Promise.resolve({
							write: async (b: ArrayBuffer) => {
								files.set(name, b.slice(0));
								await Promise.resolve();
							},
							close: () => Promise.resolve(),
							abort: () => Promise.resolve(),
						}),
					getFile: async () =>
						await Promise.resolve({
							arrayBuffer: () => Promise.resolve(files.get(name)!.slice(0)),
						}),
				}),
			removeEntry: (name: string) => {
				files.delete(name);
				return Promise.resolve();
			},
		} as unknown as FileSystemDirectoryHandle;
		const a = await OfflineMutationQueue.open(scope, secret, {
				factory,
				preferOpfs: true,
				opfsRoot: fake,
			}),
			b = await OfflineMutationQueue.open(scope, secret, {
				factory,
				preferOpfs: true,
				opfsRoot: fake,
			});
		expect(a.storageEngine).toBe('opfs');
		const results = await Promise.all([
			a.enqueue(input(0, 'opaque one')),
			b.enqueue(input(1, 'opaque two')),
		]);
		expect(results.map((x) => x.sequence).sort()).toEqual([1, 2]);
		expect(files.size).toBe(2);
		expect([...files.values()].every((v) => !new TextDecoder().decode(v).includes('opaque'))).toBe(
			true,
		);
		expect(await a.pending()).toHaveLength(2);
		a.close();
		b.close();
	});
	it('rejects ciphertext, scope and sequence tampering using actual AES-GCM', async () => {
		vi.stubGlobal('crypto', webcrypto);
		const secret = await key(),
			mutation = { ...input(0, 'sensitive'), sequence: 1, mutationId: crypto.randomUUID() },
			sealed = await encryptOfflineMutation('scope-one', secret, mutation),
			row = { ...sealed, sequence: 1, mutationId: mutation.mutationId };
		expect(
			(await decryptOfflineMutation('scope-one', secret, row, sealed.ciphertext)).mutation,
		).toEqual(mutation);
		await expect(
			decryptOfflineMutation('scope-two', secret, row, sealed.ciphertext),
		).rejects.toThrow();
		await expect(
			decryptOfflineMutation('scope-one', secret, { ...row, sequence: 2 }, sealed.ciphertext),
		).rejects.toThrow();
		const modified = new Uint8Array(sealed.ciphertext.slice(0));
		modified[0] ^= 1;
		await expect(
			decryptOfflineMutation('scope-one', secret, row, modified.buffer),
		).rejects.toThrow();
	});
});
