import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { DesktopOfflineStore } from './desktop-store.mjs';
import { createLocalDesktopBridge } from '../native_bridge/local-commands.mjs';
import {
	desktopDeltaDigest,
	parseDesktopBatch,
} from '../../../../packages/core/src/prod-batch-8/features/r03-f39-desktop-protocol.ts';

const key = Buffer.alloc(32, 23);
function fixture() {
	const directory = mkdtempSync(join(tmpdir(), 'nrj8n-desktop-test-'));
	const options = {
		filename: join(directory, 'workflow.sqlite'),
		profileId: 'local-profile',
		deviceId: 'device-local',
		key,
	};
	return { directory, options, cleanup: () => rmSync(directory, { recursive: true, force: true }) };
}
function receipt(delta, status, serverRevision) {
	return {
		deviceId: delta.deviceId,
		seq: delta.seq,
		opId: delta.opId,
		documentId: delta.documentId,
		digest: delta.digest,
		status,
		serverRevision,
	};
}

test('air-gapped CRUD and encrypted durable journal with optimistic revisions', () => {
	const f = fixture();
	let store;
	try {
		store = new DesktopOfflineStore(f.options);
		assert.equal(store.state.airGapped, true);
		assert.equal(store.get('wf'), null);
		const secret = 'private-workflow-content-123456789';
		assert.deepEqual(store.put('wf', 0, { name: secret, nodes: [{ id: 'node' }] }), {
			id: 'wf',
			revision: 1,
			seq: 1,
		});
		assert.deepEqual(store.get('wf').document, { name: secret, nodes: [{ id: 'node' }] });
		assert.throws(() => store.put('wf', 0, { name: 'stale' }), /revision conflict/);
		assert.equal(store.state.lastSeq, 1);
		assert.throws(() => store.createUploadBatch(), /Air-gapped/);
		assert.throws(() => store.applyReceipts([{}]), /Air-gapped/);
		assert.equal(store.put('wf', 1, { name: 'new' }).seq, 2);
		assert.equal(store.delete('wf', 2).seq, 3);
		assert.equal(store.get('wf'), null);
		assert.deepEqual(store.list(), []);
		for (const path of [f.options.filename, f.options.filename + '-wal']) {
			if (existsSync(path)) assert.equal(readFileSync(path).includes(Buffer.from(secret)), false);
		}
		store.close();
		store = undefined;
		assert.throws(
			() => new DesktopOfflineStore({ ...f.options, key: Buffer.alloc(32, 1) }),
			/vault key/,
		);
		assert.throws(
			() => new DesktopOfflineStore({ ...f.options, deviceId: 'different' }),
			/profile/,
		);
		store = new DesktopOfflineStore(f.options);
		assert.equal(store.state.lastSeq, 3);
		assert.equal(store.state.pendingCount, 3);
		assert.equal(store.get('wf'), null);
		store.setAirGapped(false);
		const first = store.createUploadBatch();
		assert.deepEqual(
			first.map((d) => [d.seq, d.baseRevision, d.kind]),
			[
				[1, 0, 'put'],
				[2, 1, 'put'],
				[3, 2, 'delete'],
			],
		);
		assert.equal(JSON.stringify(first).includes(secret), false);
		assert.deepEqual(store.createUploadBatch(), first);
		assert.throws(
			() => parseDesktopBatch('device-local', [{ ...first[0], baseRevision: 7 }]),
			/digest/,
		);
		assert.throws(() => parseDesktopBatch('device-local', [first[0], first[2]]), /sequence/);
		assert.throws(() => store.applyReceipts([receipt(first[1], 'accepted', 2)]), /Non-contiguous/);
		assert.equal(store.state.ackSeq, 0);
		const all = first.map((d) => receipt(d, 'accepted', d.baseRevision + 1));
		assert.deepEqual(store.applyReceipts(all), { ackSeq: 3, conflictCount: 0 });
		assert.deepEqual(store.createUploadBatch(), []);
		assert.deepEqual(store.applyReceipts(all), { ackSeq: 3, conflictCount: 0 });
		assert.throws(
			() => store.applyReceipts([{ ...all[0], digest: 'a'.repeat(64) }]),
			/does not match/,
		);
		assert.equal(store.state.pendingCount, 0);
	} finally {
		store?.close();
		f.cleanup();
	}
});

test('conflicting updates are retained and explicit keep-local rebase must be acknowledged', () => {
	const f = fixture();
	let store;
	try {
		store = new DesktopOfflineStore(f.options);
		store.setAirGapped(false);
		store.put('doc', 0, { name: 'local content' });
		store.put('doc', 1, { name: 'new local content' });
		const batch = store.createUploadBatch();
		store.applyReceipts([receipt(batch[0], 'conflict', 4), receipt(batch[1], 'conflict', 4)]);
		assert.equal(store.state.conflictCount, 2);
		assert.deepEqual(
			store.listConflicts().map((x) => x.localDocument.name),
			['local content', 'new local content'],
		);
		assert.equal(store.get('doc').document.name, 'new local content');
		assert.throws(() => store.rebaseLocal('doc', 2, 3), /stale/);
		const rebased = store.rebaseLocal('doc', 2, 4);
		assert.equal(rebased.seq, 3);
		const next = store.createUploadBatch();
		assert.equal(next[0].baseRevision, 4);
		assert.equal(store.state.conflictCount, 2);
		store.applyReceipts([receipt(next[0], 'accepted', 5)]);
		assert.equal(store.state.conflictCount, 0);
		assert.equal(store.state.ackSeq, 3);
		assert.equal(store.get('doc').document.name, 'new local content');
		assert.equal(store.list()[0].remoteRevision, 5);
	} finally {
		store?.close();
		f.cleanup();
	}
});

test('reopen after abrupt process termination preserves a committed edit', () => {
	const f = fixture();
	let store;
	try {
		const moduleUrl = new URL('./desktop-store.mjs', import.meta.url).href;
		const script = `import {DesktopOfflineStore} from ${JSON.stringify(moduleUrl)};
			import {DatabaseSync} from 'node:sqlite';
			const s=new DesktopOfflineStore({filename:${JSON.stringify(f.options.filename)},profileId:'local-profile',deviceId:'device-local',key:Buffer.alloc(32,23)});
			s.put('crash',0,{name:'committed before abrupt exit'});
			const raw=new DatabaseSync(${JSON.stringify(f.options.filename)});
			raw.exec('BEGIN IMMEDIATE; UPDATE settings SET last_seq=999 WHERE id=1;');
			process.kill(process.pid,'SIGKILL');`;
		const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
			encoding: 'utf8',
			timeout: 15000,
		});
		assert.notEqual(child.status, 0);
		assert.ok(child.signal || child.status !== null, child.stderr);
		store = new DesktopOfflineStore(f.options);
		assert.deepEqual(store.get('crash').document, { name: 'committed before abrupt exit' });
		assert.equal(store.state.pendingCount, 1);
		assert.equal(store.state.lastSeq, 1);
	} finally {
		store?.close();
		f.cleanup();
	}
});

test('accepted remote snapshot imports only with the shared profile key and never overwrites pending edits', () => {
	const first = fixture(),
		second = fixture(),
		third = fixture();
	let a, b, c;
	try {
		a = new DesktopOfflineStore(first.options);
		b = new DesktopOfflineStore({ ...second.options, deviceId: 'other-device' });
		a.setAirGapped(false);
		b.setAirGapped(false);
		a.put('shared', 0, { name: 'first device' });
		const delta = a.createUploadBatch()[0];
		const snapshot = { documentId: 'shared', revision: 1, delta };
		const ciphertext = Buffer.from(delta.body.ciphertext, 'base64');
		ciphertext[0] ^= 1;
		const { digest: _oldDigest, ...changed } = delta;
		const tampered = {
			...changed,
			body: { ...changed.body, ciphertext: ciphertext.toString('base64') },
		};
		assert.throws(() =>
			b.importRemoteSnapshot(
				{ ...snapshot, delta: { ...tampered, digest: desktopDeltaDigest(tampered) } },
				0,
			),
		);
		assert.equal(b.get('shared'), null);
		c = new DesktopOfflineStore({
			...third.options,
			deviceId: 'wrong-key-device',
			key: Buffer.alloc(32, 1),
		});
		c.setAirGapped(false);
		assert.throws(() => c.importRemoteSnapshot(snapshot, 0));
		assert.equal(c.get('shared'), null);
		assert.deepEqual(b.importRemoteSnapshot(snapshot, 0), {
			id: 'shared',
			revision: 1,
			imported: true,
		});
		assert.deepEqual(b.get('shared').document, { name: 'first device' });
		assert.equal(b.state.lastSeq, 0);
		assert.deepEqual(b.createUploadBatch(), []);
		assert.equal(b.importRemoteSnapshot(snapshot, 1).imported, false);
		b.put('shared', 1, { name: 'second device' });
		const local = b.createUploadBatch()[0];
		assert.equal(local.baseRevision, 1);
		assert.throws(() => b.importRemoteSnapshot(snapshot, 2), /pending or conflicted/);
		assert.deepEqual(b.get('shared').document, { name: 'second device' });
	} finally {
		a?.close();
		b?.close();
		c?.close();
		first.cleanup();
		second.cleanup();
		third.cleanup();
	}
});

test('local IPC dispatch is allowlisted and cannot toggle sync on or access transport/key', () => {
	const f = fixture();
	let store;
	try {
		store = new DesktopOfflineStore(f.options);
		const invoke = createLocalDesktopBridge(store),
			base = 'invoke://local/standalone_desktop_app_n8n_local_automation_stud/';
		assert.equal(invoke(base + 'state').airGapped, true);
		assert.equal(
			invoke(base + 'document/put', {
				id: 'draft',
				expectedRevision: 0,
				document: { name: 'local' },
			}).revision,
			1,
		);
		assert.deepEqual(invoke(base + 'document/get', { id: 'draft' }).document, { name: 'local' });
		assert.throws(() => invoke(base + 'document/get', { id: 'draft', path: '/other' }), /Invalid/);
		for (const denied of [
			'transport/upload',
			'transport/apply-receipts',
			'vault/key',
			'shell/execute',
			'air-gap/disable',
		]) {
			assert.throws(() => invoke(base + denied, {}), /Unknown or privileged/);
		}
		assert.equal(invoke(base + 'air-gap/enable').airGapped, true);
	} finally {
		store?.close();
		f.cleanup();
	}
});
