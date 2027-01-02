import { Client, credentials, Metadata, type ServiceError } from '@grpc/grpc-js';
import type { RemoteRebacCheckFn, RemoteRebacCheckInput, RemoteRebacReceipt } from 'n8n-core';

const CHECK = '/authzed.api.v1.PermissionsService/CheckPermission';
const MAX_MESSAGE = 16 * 1024;
const text = new TextDecoder('utf-8', { fatal: true });
const schemaName = /^[a-z][a-z0-9_]{1,62}[a-z0-9]$/;
const scopedObject = /^[A-Za-z0-9_-]{1,171}\/[A-Za-z0-9_-]{1,171}$/;

function varint(value: number) {
	if (!Number.isSafeInteger(value) || value < 0 || value > MAX_MESSAGE)
		throw new Error('Invalid protobuf value.');
	const bytes: number[] = [];
	do {
		const next = value % 128;
		value = Math.floor(value / 128);
		bytes.push(next + (value ? 128 : 0));
	} while (value);
	return Buffer.from(bytes);
}
function field(tag: number, value: string | Buffer) {
	const data = typeof value === 'string' ? Buffer.from(value, 'utf8') : value;
	return Buffer.concat([varint(tag * 8 + 2), varint(data.length), data]);
}
const objectRef = (kind: string, id: string) => Buffer.concat([field(1, kind), field(2, id)]);

/** Authzed API v1 CheckPermission wire contract; no caller-selected consistency,
 * caveat context, subject type, wildcard, or trace. See the source API definitions. */
export function serializeSpiceDbCheck(input: RemoteRebacCheckInput) {
	const tenant = Buffer.from(input.tenantId, 'utf8').toString('base64url');
	if (
		input.consistency !== 'fully_consistent' ||
		!schemaName.test(input.resourceType) ||
		!schemaName.test(input.relation) ||
		!scopedObject.test(input.resourceId) ||
		!scopedObject.test(input.subjectId) ||
		!input.resourceId.startsWith(tenant + '/') ||
		!input.subjectId.startsWith(tenant + '/')
	)
		throw new Error('Invalid scoped SpiceDB check.');
	return Buffer.concat([
		field(1, Buffer.from([0x20, 0x01])), // Consistency.fully_consistent = 4, true
		field(2, objectRef(input.resourceType, input.resourceId)),
		field(3, input.relation),
		field(4, field(1, objectRef('user', input.subjectId))),
	]);
}

type WireField = { tag: number; wire: 0; value: bigint } | { tag: number; wire: 2; value: Buffer };
function readFields(data: Buffer): WireField[] {
	if (data.length > MAX_MESSAGE) throw new Error('Oversized protobuf response.');
	let offset = 0;
	const read = () => {
		let result = 0n;
		for (let i = 0; i < 10; i++) {
			if (offset >= data.length) throw new Error('Truncated protobuf varint.');
			const byte = data.readUInt8(offset++);
			if (i === 9 && byte > 1) throw new Error('Overflowing protobuf varint.');
			result |= BigInt(byte & 127) << BigInt(i * 7);
			if (!(byte & 128)) return result;
		}
		throw new Error('Invalid protobuf varint.');
	};
	const result: WireField[] = [];
	let fieldCount = 0;
	while (offset < data.length) {
		if (++fieldCount > 128) throw new Error('Too many protobuf fields.');
		const key = read(),
			tag = Number(key >> 3n),
			wire = Number(key & 7n);
		if (!tag || tag > 536870911) throw new Error('Invalid protobuf field.');
		if (wire === 0) result.push({ tag, wire, value: read() });
		else if (wire === 2) {
			const length = read();
			if (length > BigInt(data.length - offset)) throw new Error('Truncated protobuf field.');
			const end = offset + Number(length);
			result.push({ tag, wire, value: data.subarray(offset, end) });
			offset = end;
		} else if (wire === 1 || wire === 5) {
			offset += wire === 1 ? 8 : 4;
			if (offset > data.length) throw new Error('Truncated protobuf fixed field.');
			// No supported CheckPermission response field uses fixed-width wire types.
			if (tag <= 5) throw new Error('Invalid wire type for known field.');
		} else throw new Error('Unsupported protobuf field.');
	}
	return result;
}
function unique(fields: WireField[], tag: number) {
	const values = fields.filter((part) => part.tag === tag);
	if (values.length > 1) throw new Error('Duplicate protobuf field.');
	return values[0];
}
function nested(fields: WireField[], tag: number): Buffer | undefined {
	const value = unique(fields, tag);
	if (!value) return undefined;
	if (value.wire !== 2) throw new Error('Invalid protobuf message.');
	return value.value;
}

type Reply = Pick<RemoteRebacReceipt, 'permission' | 'zedToken'>;
export function deserializeSpiceDbCheck(data: Buffer): Reply {
	const fields = readFields(data);
	const zed = nested(fields, 1),
		permission = unique(fields, 2),
		partial = nested(fields, 3);
	if (!zed || !permission || permission.wire !== 0) throw new Error('Incomplete SpiceDB response.');
	const token = nested(readFields(zed), 1);
	if (!token || !token.length || token.length > 4096) throw new Error('Invalid SpiceDB revision.');
	const zedToken = text.decode(token);
	if (
		!zedToken.trim() ||
		Array.from(zedToken).some((ch) => ch.charCodeAt(0) <= 31 || ch.charCodeAt(0) === 127)
	)
		throw new Error('Invalid SpiceDB revision.');
	const expiry = nested(fields, 5);
	if (expiry) {
		const timestamp = readFields(expiry),
			seconds = unique(timestamp, 1),
			nanos = unique(timestamp, 2);
		if (
			!seconds ||
			seconds.wire !== 0 ||
			(nanos && (nanos.wire !== 0 || nanos.value > 999999999n)) ||
			seconds.value > 253402300799n
		)
			throw new Error('Invalid SpiceDB expiry.');
		const ms = Number(seconds.value) * 1000 + (nanos ? Number(nanos.value) / 1000000 : 0);
		if (ms <= Date.now()) return { permission: 'NO_PERMISSION', zedToken };
	}
	switch (permission.value) {
		case 1n:
			return { permission: 'NO_PERMISSION', zedToken };
		case 2n:
			if (partial) throw new Error('Inconsistent caveated allow.');
			return { permission: 'HAS_PERMISSION', zedToken };
		case 3n:
			return { permission: 'CONDITIONAL_PERMISSION', zedToken };
		default:
			throw new Error('Unknown SpiceDB permission result.');
	}
}

export class Nrj8nSpiceDbClient {
	private readonly client: Client;
	constructor(
		endpoint: string,
		private readonly token: string,
		rootCa?: Buffer,
	) {
		const match = /^([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([1-9][0-9]{0,4})$/.exec(
			endpoint,
		);
		if (
			!match ||
			Number(match[2]) > 65535 ||
			!token ||
			Buffer.byteLength(token, 'utf8') > 4096 ||
			!/^[\x21-\x7e]+$/.test(token)
		)
			throw new Error('Invalid SpiceDB transport configuration.');
		this.client = new Client(endpoint, credentials.createSsl(rootCa), {
			'grpc.max_receive_message_length': MAX_MESSAGE,
			'grpc.max_send_message_length': MAX_MESSAGE,
			'grpc.enable_retries': 0,
			'grpc.enable_http_proxy': 0,
		});
	}

	readonly check: RemoteRebacCheckFn = async (input, signal) => {
		if (signal.aborted) throw new Error('SpiceDB check aborted.');
		const wire = serializeSpiceDbCheck(input),
			metadata = new Metadata({ waitForReady: true });
		metadata.set('authorization', 'Bearer ' + this.token);
		return await new Promise<RemoteRebacReceipt>((resolve, reject) => {
			const abort = () => {
				call.cancel();
				reject(new Error('SpiceDB check aborted.'));
			};
			const receiveReply = (error: ServiceError | null, reply?: Reply) => {
				signal.removeEventListener('abort', abort);
				if (error || !reply || signal.aborted) {
					reject(
						new Error('SpiceDB authoritative check unavailable (gRPC status ' + (error?.code ?? 'missing') + ').'),
					);
					return;
				}
				resolve({ request: { ...input }, ...reply });
			};
			const call = this.client.makeUnaryRequest<Buffer, Reply>(
				CHECK,
				(value) => value,
				deserializeSpiceDbCheck,
				wire,
				metadata,
				{ deadline: Date.now() + 350 },
				receiveReply,
			);
			signal.addEventListener('abort', abort, { once: true });
			if (signal.aborted) abort();
		});
	};

	close() {
		this.client.close();
	}
}
