import path from "node:path";
import { serve } from "@hono/node-server";
import { createDetentApp } from "./app.js";
import { DetentStore } from "./db/store.js";
import { DetentRuntime } from "./engine/runtime.js";

const port = Number(process.env.PORT || 3840);
const host = process.env.HOST || "0.0.0.0";
const dbPath =
  process.env.DETENT_DB_PATH || path.resolve(process.cwd(), "data/detent.db");

const store = new DetentStore(dbPath);
const runtime = new DetentRuntime(store);

await runtime.bootstrapIfEmpty();

const app = createDetentApp(runtime);

const server = serve(
  {
    fetch: app.fetch,
    port,
    hostname: host,
  },
  (info) => {
    console.log(
      `[DETENT] Kernel online at http://${info.address === "0.0.0.0" ? "127.0.0.1" : info.address}:${info.port} | SQLite WAL: ${dbPath} | Ed25519 Key: ${store.crypto.publicKeyFingerprint}`
    );
  }
);

const shutdown = () => {
  server.close();
  store.close();
  process.exit(0);
};

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
