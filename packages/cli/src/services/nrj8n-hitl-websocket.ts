import type { DatabaseConfig } from '@n8n/config';
import type { DataSource } from '@n8n/db';
import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import type { IncomingMessage, Server } from 'node:http';
import type { Duplex } from 'node:stream';
import WebSocket, { WebSocketServer } from 'ws';

import type { AuthService } from '@/auth/auth.service';
import { AUTH_COOKIE_NAME } from '@/constants';
import { validateWebSocketOrigin } from '@/push/origin-validator';
import { routedPath } from '@/utils/request-path';
import { authorizedApproval, notifyHitlChange, reserveStream, snapshot, updateKey, waitForChange, withHitlExecutor } from './nrj8n-hitl-access';
import { consumeHitlStreamTicket, HITL_WS_PATH, HITL_WS_PROTOCOL, ticketFromProtocols, type HitlStreamScope } from './nrj8n-hitl-stream-ticket';

type Snapshot = ReturnType<typeof snapshot>;
const terminal = (s: Snapshot) => s.expired || s.status === 'approved' || s.status === 'rejected';

export function approvalFrame(current: Snapshot, previous: Snapshot | null, cursor: number) {
	if (previous && previous.id === current.id && current.version === previous.version + 1 &&
		current.lamportClock > previous.lamportClock) {
		return {
			schemaVersion: 1,
			kind: 'delta',
			id: current.id,
			baseVersion: previous.version,
			version: current.version,
			lamportClock: current.lamportClock,
			delta: {
				status: current.status,
				version: current.version,
				lamportClock: current.lamportClock,
				approvals: current.approvals,
				decisionCount: current.decisionCount,
				ownDecision: current.ownDecision,
				canVote: current.canVote,
				expired: current.expired,
				quorumMet: current.quorumMet,
			},
		};
	}
	return {
		schemaVersion: 1,
		kind: 'snapshot',
		id: current.id,
		baseVersion: cursor,
		version: current.version,
		lamportClock: current.lamportClock,
		snapshot: current,
	};
}

function authCookie(header: string | undefined) {
	if (!header || header.length > 16384) return null;
	const matches = header.split(';').map(part => part.trim()).filter(part => part.startsWith(AUTH_COOKIE_NAME + '='));
	if (matches.length !== 1) return null;
	try {
		const token = decodeURIComponent(matches[0].slice(AUTH_COOKIE_NAME.length + 1));
		return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token) ? token : null;
	} catch { return null; }
}

async function sendFrame(ws: WebSocket, frame: ReturnType<typeof approvalFrame>) {
	const bytes = Buffer.from(JSON.stringify(frame), 'utf8');
	if (bytes.length > 16384 || ws.bufferedAmount > 65536 || ws.readyState !== WebSocket.OPEN)
		throw new Error('Approval socket unavailable.');
	await new Promise<void>((resolve, reject) =>
		ws.send(bytes, { binary: true }, error => error ? reject(error) : resolve()),
	);
}

// Coalesce only simultaneous identical authenticated reads. No result is cached
// after completion, and distinct cookies or resources can never share a result.
const inflight = new Map<string, ReturnType<typeof authorizedApproval>>();
async function readCurrent(source: DataSource, config: DatabaseConfig, auth: AuthService, cookie: string, scope: HitlStreamScope) {
	const key = JSON.stringify([createHash('sha256').update(cookie).digest('hex'), scope.tenant_id, scope.actor_id, scope.workflow_id, scope.approval_id]);
	const existing = inflight.get(key);
	if (existing) return await existing;
	const read = async () => {
		const actor = await auth.authenticateUserByCookie(cookie);
		if (actor.id !== scope.actor_id) return null;
		return await authorizedApproval(source, config, actor.id, scope.tenant_id, scope.workflow_id, scope.approval_id);
	};
	const task = read();
	inflight.set(key, task);
	try { return await task; }
	finally { if (inflight.get(key) === task) inflight.delete(key); }
}

async function serve(
	ws: WebSocket,
	source: DataSource,
	config: DatabaseConfig,
	auth: AuthService,
	cookie: string,
	scope: HitlStreamScope,
	release: () => void,
) {
	const abort = new AbortController();
	const close = () => abort.abort();
	ws.once('close', close);
	ws.on('error', close);
	ws.on('message', () => ws.close(1008, 'Read-only approval stream'));
	let previous: Snapshot | null = null;
	const deadline = Date.now() + 15000;
	const deadlineTimer = setTimeout(() => {
		abort.abort();
		if (ws.readyState === WebSocket.OPEN) ws.close(1000);
	}, 15000);
	deadlineTimer.unref();
	try {
		while (!abort.signal.aborted && Date.now() < deadline) {
			// Arm the wake before the database read to avoid losing a concurrent commit.
			const change = waitForChange(updateKey(scope.tenant_id, scope.approval_id), abort.signal);
			const row = await readCurrent(source, config, auth, cookie, scope);
			if (!row || abort.signal.aborted || row.version < scope.after_version ||
				(previous && row.version < previous.version)) throw new Error('Approval scope unavailable.');
			const current = snapshot(row, scope.actor_id);
			if (!previous || current.version !== previous.version || current.expired !== previous.expired) {
				await sendFrame(ws, approvalFrame(current, previous, previous?.version ?? scope.after_version));
				previous = current;
			}
			if (terminal(current)) return;
			await change;
		}
	} catch {
		// Never send authorization or driver error details to a client.
		if (ws.readyState === WebSocket.OPEN) ws.close(1008, 'Approval stream unavailable');
	} finally {
		clearTimeout(deadlineTimer);
		abort.abort();
		release();
		if (ws.readyState === WebSocket.OPEN) ws.close(1000);
	}
}

/** Durable PostgreSQL notifications contain only opaque row scope, and are
 * delivered after commit. They are wake hints, never permission or state.
 * Periodic reads remain the deterministic fallback if the listener fails. */
function listenForCommits(source: DataSource, config: DatabaseConfig) {
	let closed = false;
	let runner: ReturnType<DataSource['createQueryRunner']> | undefined;
	let channel: EventEmitter | undefined;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let busy = false;
	let disconnecting = false;
	const onNotification = (value: unknown) => {
		if (!value || typeof value !== 'object' || !('channel' in value) || value.channel !== 'nrj8n_hitl_updates' ||
			!('payload' in value) || typeof value.payload !== 'string' || value.payload.length > 2048) return;
		try {
			const parsed: unknown = JSON.parse(value.payload);
			if (Array.isArray(parsed) && parsed.length === 3 &&
				parsed[0] === config.tablePrefix + 'nrj8n_core_f03_state_f03' &&
				typeof parsed[1] === 'string' && typeof parsed[2] === 'string')
				notifyHitlChange(parsed[1], parsed[2]);
		} catch {}
	};
	const disconnect = async () => {
		if (disconnecting) return;
		disconnecting = true;
		const active = runner, native = channel;
		native?.off('notification', onNotification);
		native?.off('end', onLost);
		channel = undefined;
		runner = undefined;
		try {
			if (active) {
				try { await active.query('UNLISTEN nrj8n_hitl_updates'); } catch {}
				try { await active.release(); } catch {}
			}
		} finally {
			native?.off('error', onLost);
			disconnecting = false;
		}
	};
	const schedule = () => {
		if (closed || timer) return;
		timer = setTimeout(() => {
			timer = undefined;
			connect().catch(() => schedule());
		}, 5000);
		timer.unref();
	};
	const onLost = () => {
		disconnect().then(schedule, schedule);
	};
	const connect = async () => {
		if (closed || busy || disconnecting || runner) return;
		busy = true;
		try {
			const next = source.createQueryRunner();
			runner = next;
			const native: unknown = await next.connect();
			if (closed || runner !== next || !(native instanceof EventEmitter)) throw new Error('Notification connection unavailable.');
			channel = native;
			channel.on('notification', onNotification);
			channel.on('error', onLost);
			channel.once('end', onLost);
			await next.query('LISTEN nrj8n_hitl_updates');
		} catch {
			await disconnect();
			schedule();
		} finally {
			busy = false;
		}
	};
	connect().catch(schedule);
	return async () => {
		closed = true;
		if (timer) clearTimeout(timer);
		await disconnect();
	};
}

export function installHitlWebSocket(server: Server, source: DataSource, config: DatabaseConfig, auth: AuthService) {
	const wss = new WebSocketServer({
		noServer: true,
		maxPayload: 1024,
		perMessageDeflate: false,
		handleProtocols: protocols => protocols.has(HITL_WS_PROTOCOL) ? HITL_WS_PROTOCOL : false,
	});
	let pending = 0;
	let stopping = false;
	const onUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
		if (routedPath(req) !== HITL_WS_PATH) return;
		if (stopping || pending >= 64 || wss.clients.size >= 256 || req.url !== HITL_WS_PATH ||
			!validateWebSocketOrigin(req.headers).isValid) { socket.destroy(); return; }
		const origin = req.headers.origin;
		const cookie = authCookie(req.headers.cookie);
		const protocol = req.headers['sec-websocket-protocol'];
		const ticket = ticketFromProtocols(typeof protocol === 'string' ? protocol : undefined);
		if (!origin || !cookie || !ticket) { socket.destroy(); return; }
		pending++;
		const timeout = setTimeout(() => socket.destroy(), 5000);
		const onError = () => socket.destroy();
		socket.once('error', onError);
		const upgrade = async () => {
			const actor = await auth.authenticateUserByCookie(cookie);
			const scope = await withHitlExecutor(source, config, async db =>
				await consumeHitlStreamTicket(db, ticket, actor.id, cookie, origin),
			);
			if (stopping || !scope || socket.destroyed) throw new Error('Invalid stream ticket.');
			const row = await authorizedApproval(source, config, actor.id, scope.tenant_id, scope.workflow_id, scope.approval_id);
			if (stopping || !row || row.version < scope.after_version || socket.destroyed || wss.clients.size >= 256)
				throw new Error('Stream denied.');
			const release = reserveStream(scope.tenant_id, scope.actor_id);
			socket.once('close', release);
			try {
				wss.handleUpgrade(req, socket, head, ws => {
					socket.off('error', onError);
					serve(ws, source, config, auth, cookie, scope, release).catch(() => {
						release();
						ws.terminate();
					});
				});
			} catch (error) { release(); throw error; }
		};
		upgrade().catch(() => socket.destroy()).finally(() => {
			pending--;
			clearTimeout(timeout);
		});
	};
	server.on('upgrade', onUpgrade);
	const stopListener = listenForCommits(source, config);
	const stop = async () => {
		if (stopping) return;
		stopping = true;
		server.off('upgrade', onUpgrade);
		for (const client of wss.clients) client.terminate();
		wss.close();
		await stopListener();
	};
	server.once('close', () => { stop().catch(() => {}); });
	return stop;
}
