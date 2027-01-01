import {
	context,
	defaultTextMapGetter,
	defaultTextMapSetter,
	SpanKind,
	SpanStatusCode,
	trace,
	type Context,
	type Tracer,
} from '@opentelemetry/api';
import { W3CTraceContextPropagator } from '@opentelemetry/core';

const propagator = new W3CTraceContextPropagator();
const safeId = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,128}$/.test(v);
export type Nrj8nSpanKind = 'workflow' | 'node' | 'llm' | 'api';
export interface Nrj8nSpanScope {
	workflowId?: string | undefined;
	executionId?: string | undefined;
	nodeId?: string | undefined;
	kind: Nrj8nSpanKind;
	runIndex?: number;
}
/** Native OpenTelemetry API, using the host's configured provider and context.
 * No extra telemetry transport, fabricated spans, raw inputs, or secrets. */
export async function withNrj8nSpan<T>(
	scope: Nrj8nSpanScope,
	work: () => Promise<T>,
	tracer: Tracer = trace.getTracer('nrj8n.workflow.attribution'),
) {
	const attrs: Record<string, string | number> = { 'nrj8n.span.kind': scope.kind };
	if (safeId(scope.workflowId)) attrs['n8n.workflow.id'] = scope.workflowId;
	if (safeId(scope.executionId)) attrs['n8n.execution.id'] = scope.executionId;
	if (safeId(scope.nodeId)) attrs['n8n.node.id'] = scope.nodeId;
	if (
		typeof scope.runIndex === 'number' &&
		Number.isSafeInteger(scope.runIndex) &&
		scope.runIndex >= 0
	)
		attrs['n8n.node.run_index'] = scope.runIndex;
	return await tracer.startActiveSpan(
		'nrj8n.' + scope.kind,
		{
			kind: scope.kind === 'api' || scope.kind === 'llm' ? SpanKind.CLIENT : SpanKind.INTERNAL,
			attributes: attrs,
		},
		async (span) => {
			try {
				return await work();
			} catch (error) {
				span.setStatus({ code: SpanStatusCode.ERROR });
				throw error;
			} finally {
				span.end();
			}
		},
	);
}
/** Inject only traceparent/tracestate, never baggage or application payload.
 * No active valid SDK span means an empty carrier, not a fake trace. */
export function injectNrj8nTraceContext(active: Context = context.active()) {
	const carrier: Record<string, string> = {};
	propagator.inject(active, carrier, defaultTextMapSetter);
	return carrier;
}
export function extractNrj8nTraceContext(
	headers: Record<string, string>,
	base: Context = context.active(),
) {
	const carrier: Record<string, string> = {};
	if (typeof headers.traceparent === 'string') carrier.traceparent = headers.traceparent;
	if (typeof headers.tracestate === 'string') carrier.tracestate = headers.tracestate;
	return propagator.extract(base, carrier, defaultTextMapGetter);
}
