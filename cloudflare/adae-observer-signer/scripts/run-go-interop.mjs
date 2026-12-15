import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const signerDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(signerDir, "../..");
const goModuleDir = join(repositoryRoot, "interop/go");
const vitest = join(signerDir, "node_modules/vitest/vitest.mjs");
const testPattern = "emits a verifier-compatible public-only ML-DSA(-87)? interop vector";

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
const vectorSpecs = [
  { marker: "ADAE_WORKER_INTEROP_VECTOR:", algorithm: "ML-DSA-65" },
  { marker: "ADAE_WORKER_INTEROP_VECTOR_87:", algorithm: "ML-DSA-87" },
];
const vectors = vectorSpecs.map(({ marker, algorithm }) => {
  const line = output.split(/\r?\n/).find((candidate) => candidate.includes(marker));
  if (!line) throw new Error(`workerd did not emit the ${algorithm} public interop vector`);
  const markerIndex = line.indexOf(marker);
  const vector = JSON.parse(line.slice(markerIndex + marker.length).trim());
  if (vector.algorithm !== algorithm || !vector.public_key || !vector.signature || !vector.message) {
    throw new Error(`workerd emitted an incomplete ${algorithm} interop vector`);
  }
  return vector;
});

const tempDir = mkdtempSync(join(tmpdir(), "adae-workerd-interop-"));
try {
  for (const vector of vectors) {
    const vectorPath = join(tempDir, `${vector.algorithm.toLowerCase()}.json`);
    writeFileSync(vectorPath, `${JSON.stringify(vector)}\n`, { mode: 0o600 });
    const go = run("go", ["test", "-run", "^TestCloudflareWorkerMLDSAInteropFromWorkerd$", "-count=1", "./cmd/adae-pq-tls-proxy"], {
      cwd: goModuleDir,
      env: { ...process.env, ADAE_WORKER_INTEROP_VECTOR_PATH: vectorPath },
    });
    process.stdout.write(go.stdout);
  }
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
