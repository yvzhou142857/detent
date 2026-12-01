import type { DetentRuntime } from "../engine/runtime.js";
import { TOOL_CATALOG } from "../tools/registry.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: Record<string, unknown>;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export function handleMcpJsonRpc(
  runtime: DetentRuntime,
  req: JsonRpcRequest
): JsonRpcResponse | null {
  const id = req.id ?? null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32600,
        message: "Invalid JSON-RPC 2.0 request envelope",
      },
    };
  }

  if (req.method === "notifications/initialized") {
    return null;
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "detent-mcp-policy-gateway",
          version: "1.0.0",
        },
        _meta: {
          publicKeyFingerprint: runtime.store.crypto.publicKeyFingerprint,
        },
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: TOOL_CATALOG.map((tool) => ({
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema,
        })),
      },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    const contextText =
      typeof params._contextText === "string" ? params._contextText : undefined;

    const known = TOOL_CATALOG.find((t) => t.name === toolName);
    if (!known) {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32602,
          message: `Unknown MCP tool: "${toolName}"`,
          data: { availableTools: TOOL_CATALOG.map((t) => t.name) },
        },
      };
    }

    const guarded = runtime.executeGuardedMcpTool({
      toolName,
      args: toolArgs,
      contextText,
    });

    const isError = guarded.verdict === "DENY_TRIP";
    const headFrame =
      guarded.runDetail.frames[guarded.runDetail.frames.length - 1];

    return {
      jsonrpc: "2.0",
      id,
      result: {
        isError,
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                verdict: guarded.verdict,
                runId: guarded.runDetail.run.id,
                summary: guarded.runDetail.run.summary,
                protectedUsd: guarded.runDetail.run.protectedUsd,
                settledUsd: guarded.runDetail.run.settledUsd,
                toolOutput: guarded.toolOutput,
                cryptoReceipt: {
                  chainHeadHash: guarded.runDetail.run.chainHeadHash,
                  signature: headFrame?.signature ?? null,
                  publicKeyFingerprint: runtime.store.crypto.publicKeyFingerprint,
                  chainVerified: guarded.runDetail.chainVerification.valid,
                },
              },
              null,
              2
            ),
          },
        ],
        _meta: {
          detentRunId: guarded.runDetail.run.id,
          verdict: guarded.verdict,
          chainHeadHash: guarded.runDetail.run.chainHeadHash,
          publicKeyFingerprint: runtime.store.crypto.publicKeyFingerprint,
        },
      },
    };
  }

  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32601,
      message: `Method not found: ${req.method}`,
    },
  };
}
