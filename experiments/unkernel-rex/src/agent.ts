// The coding agent: Pi Durable's agent loop in its own Durable Object, so it
// has its own memory budget and survives resets (PiHarness resumes runs from
// Pi's checkpoints). Its tools act on the Rex guest through RexMachine.

import { DurableObject } from "cloudflare:workers";
import { createModels } from "@earendil-works/pi-ai";
import type { Provider, ToolCall } from "@earendil-works/pi-ai";
import { fauxAssistantMessage, fauxProvider, fauxToolCall } from "@earendil-works/pi-ai/providers/faux";
import type { FauxProviderHandle } from "@earendil-works/pi-ai/providers/faux";
import { createRegistry, Harness, section } from "@earendil-works/pi-durable";
import type { EntryRecord } from "@earendil-works/pi-durable";
import { PiHarness } from "agents/harness/pi";
import { Lifecycle } from "agents/lifecycle";
import { createAI } from "agents/models/pi-ai";
import { rexAgentInstructions, rexTools } from "./agent-tools.ts";
import type { GuestExecRequest, GuestExecResult } from "./guest-exec.ts";

export const DEFAULT_AGENT_MODEL = "@cf/deepseek-ai/deepseek-v4.1-flash-1214";

interface MachineStub {
  guestExec(request: GuestExecRequest): Promise<GuestExecResult>;
}

export interface AgentEnv {
  MACHINE: { getByName(name: string): MachineStub };
  AI?: Ai;
  /** Workers AI model id. Default DEFAULT_AGENT_MODEL. */
  REX_AGENT_MODEL?: string;
  /** AI Gateway id to route model requests through (optional). */
  REX_AI_GATEWAY_ID?: string;
  /** Local testing only: use a scripted model (see setFauxScript) instead of Workers AI. */
  REX_AGENT_FAUX?: string;
}

/** One scripted model turn for local tests: a tool call, or a final answer. */
export type FauxStep = { tool: string; args: ToolCall["arguments"] } | { text: string };

/** A transcript entry, reduced to what a client shows. */
export interface AgentMessage {
  kind: string;
  role?: string;
  text?: string;
  /** Arguments as JSON text. */
  toolCalls?: Array<{ name: string; arguments: string }>;
  toolName?: string;
  isError?: boolean;
}

export class RexAgent extends DurableObject<AgentEnv> {
  private readonly faux: FauxProviderHandle | undefined;
  private readonly registry = createRegistry();
  private readonly harness: PiHarness;

  constructor(ctx: DurableObjectState, env: AgentEnv) {
    super(ctx, env);
    let provider: Provider;
    let model: { provider: string; id: string };
    if (env.REX_AGENT_FAUX === "1") {
      this.faux = fauxProvider();
      provider = this.faux.provider;
      model = this.faux.getModel();
    } else {
      if (!env.AI) {
        throw new Error("RexAgent needs the AI binding");
      }
      const ai = createAI({ binding: env.AI, ...(env.REX_AI_GATEWAY_ID ? { id: env.REX_AI_GATEWAY_ID } : null) });
      provider = ai.provider;
      model = ai(env.REX_AGENT_MODEL || DEFAULT_AGENT_MODEL);
    }
    this.registry.install({
      name: "rex",
      sections: [section("preamble", () => rexAgentInstructions, { tag: false })],
      tools: rexTools((request) => env.MACHINE.getByName("rex-probe").guestExec(request)),
    });
    this.harness = new PiHarness({
      harness: ({ storage, context, instrument }) => {
        const models = createModels();
        models.setProvider(provider);
        return Harness.open(storage, instrument({ models, registry: this.registry }), context);
      },
      defaults: { model, maxTurns: 60 },
      agentName: "rex-agent",
    });
    Lifecycle.install(this).use(this.harness);
  }

  /** Queue a prompt. Returns at once, after Pi has stored it. */
  async submit(prompt: string, operationId?: string) {
    const receipt = await this.harness.submit(prompt, operationId ? { operationId } : undefined);
    return { operationId: receipt.operationId };
  }

  /** Wait up to `waitMs` for an operation. `status` is "running" if it has not finished. */
  async wait(operationId: string, waitMs = 25_000) {
    try {
      return await this.harness.wait(operationId, { signal: AbortSignal.timeout(waitMs) });
    } catch (error) {
      if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
        return { operationId, status: "running" as const };
      }
      throw error;
    }
  }

  async messages(): Promise<Array<AgentMessage>> {
    const entries = await this.harness.session().messages();
    return entries.map(toMessage);
  }

  async status() {
    return { busy: await this.harness.session().busy(), pending: await this.harness.pending() };
  }

  /** Abort the running work and withdraw queued prompts. */
  async abortWork() {
    await this.harness.session().abort();
  }

  /** Local testing only: the model's next turns. */
  async setFauxScript(steps: Array<FauxStep>) {
    if (!this.faux) {
      throw new Error("Not in faux mode (REX_AGENT_FAUX=1)");
    }
    this.faux.setResponses(steps.map((step) => "tool" in step
      ? fauxAssistantMessage(fauxToolCall(step.tool, step.args), { stopReason: "toolUse" })
      : fauxAssistantMessage(step.text)));
  }
}

function toMessage(entry: EntryRecord): AgentMessage {
  const result: AgentMessage = { kind: entry.kind };
  const message = entry.model?.[0];
  if (!message) {
    return result;
  }
  result.role = message.role;
  const content = typeof message.content === "string"
    ? [{ type: "text" as const, text: message.content }]
    : message.content;
  const texts: Array<string> = [];
  const calls: Array<{ name: string; arguments: string }> = [];
  for (const part of content) {
    if (part.type === "text" && part.text) {
      texts.push(part.text);
    } else if (part.type === "toolCall") {
      calls.push({ name: part.name, arguments: JSON.stringify(part.arguments) });
    }
  }
  if (texts.length) {
    result.text = texts.join("\n");
  }
  if (calls.length) {
    result.toolCalls = calls;
  }
  if (message.role === "toolResult") {
    result.toolName = message.toolName;
    if (message.isError) {
      result.isError = true;
    }
  }
  return result;
}
