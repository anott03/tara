/**
 * Effect tracing and structured logging bridged to Cloudflare Workers
 * Observability.
 *
 * The Worker uses Cloudflare's native observability pipeline rather than a
 * Worker-side OTLP client:
 *
 * - `tracing.startActiveSpan` (compatibility date >= 2026-07-28) receives
 *   Effect spans, nesting them under Cloudflare's request and RPC spans.
 * - `console.log` structured objects become Workers Logs.
 * - Cloudflare owns sampling, buffering, and export. `alchemy.run.ts` enables
 *   Workers Traces/Logs and optionally attaches `ObservabilityDestination`
 *   resources to push the same data over OTLP to an external collector.
 *
 * Build the layer per event/request with `runTelemetry` or `telemetryLayer`;
 * it snapshots the currently active Cloudflare span, so do not reuse a layer
 * across invocations.
 *
 * @example
 * ```ts
 * // src/worker.ts
 * import { Effect } from "effect";
 * import { runTelemetry } from "./telemetry.ts";
 *
 * // Replace Effect.runPromise(...) with:
 * return runTelemetry(
 *   startRemoteRex(kernel, assets, options).pipe(
 *     Effect.withSpan("RexMachine.boot", { attributes: { "rex.memoryMiB": 96 } }),
 *   ),
 * );
 *
 * // src/guest.ts — annotate the returned Effects (no runtime change needed):
 * export function probeRex(...) {
 *   return Effect.tryPromise(async () => { ... }).pipe(
 *     Effect.withSpan("rex.probe", { attributes: { "rex.memoryMiB": memoryMiB } }),
 *   );
 * }
 * ```
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { tracing as cloudflareTracing } from "cloudflare:workers";
import { Cause, Effect, Exit, Layer, Logger, Option, Tracer } from "effect";

type SpanOptions = Parameters<Tracer.Tracer["span"]>[0];
type RunInContext = ReturnType<typeof AsyncLocalStorage.snapshot>;
type CloudflareSpan = ReturnType<typeof cloudflareTracing.startSpan>;

interface AsyncContext {
  readonly run: RunInContext;
  readonly activeSpanId: string | undefined;
}

const isCloudflareSpan = (span: Tracer.AnySpan): span is Span =>
  "cloudflareAsyncContext" in span;

class Span extends Tracer.NativeSpan {
  readonly cloudflareAsyncContext: AsyncContext;

  constructor(
    options: SpanOptions,
    asyncContext: AsyncContext,
    readonly cloudflareSpan?: CloudflareSpan,
  ) {
    // Follow Cloudflare's sampling decision. If traces are disabled or the
    // runtime lacks the tracing API, descendants stay Effect-local.
    super({
      ...options,
      sampled: options.sampled && (cloudflareSpan?.isTraced ?? false),
    });
    this.cloudflareAsyncContext = asyncContext;
  }

  override attribute(key: string, value: unknown): void {
    super.attribute(key, value);
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      this.cloudflareSpan?.setAttribute(key, value);
    }
  }

  override end(endTime: bigint, exit: Exit.Exit<unknown, unknown>): void {
    super.end(endTime, exit);
    const outcome = Exit.isSuccess(exit)
      ? "success"
      : Cause.hasInterruptsOnly(exit.cause)
        ? "interrupted"
        : "failure";
    this.cloudflareSpan?.setAttribute("effect.exit", outcome);
    if (Exit.isFailure(exit) && outcome === "failure") {
      this.cloudflareSpan?.setStatus({
        code: "error",
        message: Cause.prettyErrors(exit.cause)[0]?.message,
      });
    }
    this.cloudflareSpan?.end();
  }
}

const activeSpanId = () =>
  cloudflareTracing.getActiveSpan()?.spanContext().spanId;

const capture = (): AsyncContext => ({
  run: AsyncLocalStorage.snapshot(),
  activeSpanId: activeSpanId(),
});

const enter = <A>(context: AsyncContext, f: () => A): A =>
  activeSpanId() === context.activeSpanId ? f() : context.run(f);

const makeCloudflareTracer = (): Tracer.Tracer => {
  const invocationContext = capture();

  const contextFor = (span: Tracer.AnySpan | undefined): AsyncContext => {
    let current = span;
    while (current?._tag === "Span") {
      if (isCloudflareSpan(current)) {
        return current.cloudflareAsyncContext;
      }
      current = Option.getOrUndefined(current.parent);
    }
    return invocationContext;
  };

  return Tracer.make({
    span(options) {
      const parentContext = options.root
        ? invocationContext
        : contextFor(Option.getOrUndefined(options.parent));
      if (!options.sampled || cloudflareTracing.startActiveSpan === undefined) {
        return new Span(options, parentContext);
      }
      return enter(parentContext, () =>
        cloudflareTracing.startActiveSpan(
          options.name,
          (span) => new Span(options, capture(), span),
        ),
      );
    },
    context(primitive, fiber) {
      return enter(contextFor(fiber.cache.span), () =>
        primitive["~effect/Effect/evaluate"](fiber),
      );
    },
  });
};

const structuredLogger = Logger.make((options) => {
  const entry = Logger.formatStructured.log(options);
  const span = options.fiber.cache.span;
  return span === undefined
    ? entry
    : { ...entry, trace_id: span.traceId, span_id: span.spanId };
});

const cloudflareLogger = Logger.withConsoleLog(structuredLogger);

/**
 * Per-event Effect telemetry layer: Cloudflare-native tracer plus structured
 * JSON logs captured by Workers Logs.
 */
export const telemetryLayer = (): Layer.Layer<never> =>
  Layer.mergeAll(
    // Capture the active Cloudflare span now, when the handler calls us, not
    // later inside an Effect scheduler fiber.
    Layer.succeed(Tracer.Tracer, makeCloudflareTracer()),
    Logger.layer([cloudflareLogger], { mergeWithExisting: false }),
  );

/**
 * Run an Effect with a fresh per-event telemetry layer. Use this in place of
 * `Effect.runPromise` from Worker handlers and Durable Object methods.
 */
export const runTelemetry = <A, E>(
  effect: Effect.Effect<A, E>,
): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provide(telemetryLayer())));
