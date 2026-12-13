import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const signerDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(signerDir, "../..");
const goModuleDir = join(repositoryRoot, "interop/go");
const vitest = join(signerDir, "node_modules/vitest/vitest.mjs");
const testPattern = "emits a verifier-compatible public-only ML-DSA interop vector";

function run(command, args, options) {
  const result = spawnSync(command, args, { encoding: "utf8", ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    process.stderr.write(result.stdout || "");
    process.stderr.write(result.stderr || "");
    throw new Error(`${command} exited with status ${result.status}`);
  }
  return result;
}

const runtime = run(process.execPath, [vitest, "run", "--config", "vitest.config.mjs", "--testNamePattern", testPattern], {
  cwd: signerDir,
  env: { ...process.env, ADAE_EMIT_WORKER_INTEROP_VECTOR: "1" },
});
const output = `${runtime.stdout}\n${runtime.stderr}`;
const marker = output.split(/\r?\n/).find((line) => line.includes("ADAE_WORKER_INTEROP_VECTOR:"));
if (!marker) throw new Error("workerd did not emit the ML-DSA public interop vector");
const markerIndex = marker.indexOf("ADAE_WORKER_INTEROP_VECTOR:");
const vectorJSON = marker.slice(markerIndex + "ADAE_WORKER_INTEROP_VECTOR:".length).trim();
const vector = JSON.parse(vectorJSON);
if (vector.algorithm !== "ML-DSA-65" || !vector.public_key || !vector.signature || !vector.message) {
  throw new Error("workerd emitted an incomplete ML-DSA interop vector");
}

const tempDir = mkdtempSync(join(tmpdir(), "adae-workerd-interop-"));
const vectorPath = join(tempDir, "vector.json");
try {
  writeFileSync(vectorPath, `${JSON.stringify(vector)}\n`, { mode: 0o600 });
  const go = run("go", ["test", "-run", "^TestCloudflareWorkerMLDSAInteropFromWorkerd$", "-count=1", "./cmd/adae-pq-tls-proxy"], {
    cwd: goModuleDir,
    env: { ...process.env, ADAE_WORKER_INTEROP_VECTOR_PATH: vectorPath },
  });
  process.stdout.write(go.stdout);
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
