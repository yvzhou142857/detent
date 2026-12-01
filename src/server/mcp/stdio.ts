import path from "node:path";
import readline from "node:readline";
import { DetentStore } from "../db/store.js";
import { DetentRuntime } from "../engine/runtime.js";
import { handleMcpJsonRpc, type JsonRpcRequest } from "./handler.js";

const dbPath = process.env.DETENT_DB_PATH || path.resolve(process.cwd(), "data/detent.db");
const store = new DetentStore(dbPath);
const runtime = new DetentRuntime(store);

const rl = readline.createInterface({
  input: process.stdin,
  terminal: false,
});

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed) as JsonRpcRequest;
    const response = handleMcpJsonRpc(runtime, req);
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  } catch (err) {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: err instanceof Error ? err.message : "Parse error",
        },
      })}\n`
    );
  }
});
