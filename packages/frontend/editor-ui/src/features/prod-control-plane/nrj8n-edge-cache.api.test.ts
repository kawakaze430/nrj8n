import { vi } from 'vitest';
import { NativeEdgeClient, readEdgeSse } from './nrj8n-edge-cache.api';
const id = 'ce02257d-6891-4be1-87eb-4c28fc4c9558';
const response = (parts: string[]) =>
	new Response(
		new ReadableStream({
			start(controller) {
				for (const part of parts) controller.enqueue(new TextEncoder().encode(part));
				controller.close();
			},
		}),
		{ headers: { 'content-type': 'text/event-stream' } },
	);
describe('F21 native browser edge boundary', () => {
	it('consumes fragmented bounded SSE and requires the exact server done count', async () => {
		const frames: unknown[] = [],
			signal = new AbortController().signal;
		expect(
			await readEdgeSse(
				response([
					'event: da',
					'ta\ndata: {"v":1}\n',
					'\nevent: data\ndata: {"v":2}\n\nevent: done\ndata: {"chunks":2}\n\n',
				]),
				signal,
				(v) => frames.push(v),
			),
		).toBe(2);
		expect(frames).toEqual([{ v: 1 }, { v: 2 }]);
		await expect(
			readEdgeSse(response(['event: data\ndata: {}\n\n']), signal, () => {}),
		).rejects.toThrow('ended before');
		await expect(
			readEdgeSse(response(['event: done\ndata: {"chunks":2}\n\n']), signal, () => {}),
		).rejects.toThrow('completion');
		await expect(
			readEdgeSse(
				response([
					'event: data\ndata: {}\n\nevent: done\ndata: {"chunks":1}\n\nevent: data\ndata: {}\n\n',
				]),
				signal,
				() => {},
			),
		).rejects.toThrow('frame');
	});
	it('posts only a native workflow reference, rejects arbitrary URLs and fixture metrics invented by callers', async () => {
		const transport = vi
				.fn<typeof fetch>()
				.mockResolvedValue(
					new Response(
						JSON.stringify({
							data: {
								schemaVersion: 1,
								source: 'redis',
								remoteDegraded: false,
								value: { safe: true },
							},
						}),
					),
				),
			client = new NativeEdgeClient(transport),
			signal = new AbortController().signal;
		expect(await client.execute('project', id, 'workflow-123', signal)).toEqual({
			source: 'redis',
			remoteDegraded: false,
			value: { safe: true },
		});
		expect(JSON.parse(String(transport.mock.calls[0][1]?.body))).toEqual({
			schemaVersion: 1,
			requestRef: 'workflow-123',
		});
		expect(transport.mock.calls[0][1]).toMatchObject({
			redirect: 'error',
			credentials: 'same-origin',
			cache: 'no-store',
		});
		await expect(client.execute('project', id, 'https://evil.example', signal)).rejects.toThrow(
			'workflow ID',
		);
		expect(transport).toHaveBeenCalledTimes(1);
	});
});
