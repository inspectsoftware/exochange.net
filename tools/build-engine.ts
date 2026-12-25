import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { GENERATED, MANIFEST, PROGRAM, REPOSITORY, RUST_VERSION } from "./engine-files.ts";

const BINDGEN_VERSION = "0.2.130";
const MAX_CARGO_OUTPUT = 64 * 1024 * 1024;
const FLAG_SEPARATOR = "\x1f";

function run(command: string, args: string[], environment: NodeJS.ProcessEnv = {}): string {
  const { status, stdout, error } = spawnSync(command, args, {
    cwd: REPOSITORY,
    encoding: "utf8",
    env: { ...process.env, ...environment },
    maxBuffer: MAX_CARGO_OUTPUT,
    stdio: ["ignore", "pipe", "inherit"],
  });
  if (error) throw error;
  if (status !== 0) throw new Error(`${command} ${args[0]} ended with code ${status}`);
  return stdout;
}

function requireRust() {
  const version = run("rustc", ["--version"]).split(" ")[1];
  if (version === RUST_VERSION) return;
  throw new Error(
    `This build needs Rust ${RUST_VERSION}, not ${version}, because another version gives an ` +
      `engine with other bytes. Install it with "rustup toolchain install ${RUST_VERSION}", ` +
      `then set the environment variable RUSTUP_TOOLCHAIN to ${RUST_VERSION}.`,
  );
}

function findBindgen(): string {
  const command = process.env.WASM_BINDGEN || "wasm-bindgen";
  const { stdout, error } = spawnSync(command, ["--version"], { encoding: "utf8" });
  const version = error ? undefined : stdout.trim().split(" ")[1];
  if (version === BINDGEN_VERSION) return command;
  const problem = version
    ? `${command} is version ${version}`
    : `${command} can't be started (${error?.message ?? "no version printed"})`;
  throw new Error(
    `${problem}, but this build needs wasm-bindgen ${BINDGEN_VERSION}.\n` +
      `Install it with "cargo install wasm-bindgen-cli --version ${BINDGEN_VERSION} --locked", ` +
      "or name the program in the environment variable WASM_BINDGEN.",
  );
}

function withoutLocalPaths(): string {
  const { target_directory: target } = JSON.parse(
    run("cargo", ["metadata", "--no-deps", "--format-version=1"]),
  );
  const names = {
    "/home": homedir(),
    "/cargo": process.env.CARGO_HOME || join(homedir(), ".cargo"),
    "/target": target,
    "/exochange": REPOSITORY.replace(/[\\/]$/, ""),
  };
  return Object.entries(names)
    .map(([name, path]) => `--remap-path-prefix=${path}=${name}`)
    .join(FLAG_SEPARATOR);
}

function compileEngine(): string {
  const messages = run(
    "cargo",
    [
      "build",
      "--locked",
      "--package=engine",
      "--lib",
      "--target=wasm32-unknown-unknown",
      "--profile=wasm",
      "--message-format=json-render-diagnostics",
    ],
    { CARGO_ENCODED_RUSTFLAGS: withoutLocalPaths() },
  );
  const program = messages
    .split("\n")
    .filter(Boolean)
    .flatMap((line): string[] => JSON.parse(line).filenames ?? [])
    .find((file) => /[\\/]engine\.wasm$/.test(file));
  if (!program) throw new Error("cargo did not name the engine.wasm it built");
  if (readFileSync(program).includes(homedir())) {
    throw new Error(`${program} names a folder of this computer`);
  }
  return program;
}

export function buildEngine(directory: string) {
  requireRust();
  const bindgen = findBindgen();
  const program = compileEngine();
  mkdirSync(directory, { recursive: true });
  rmSync(join(directory, MANIFEST), { force: true });
  run(bindgen, [
    program,
    "--target=web",
    "--out-name=engine",
    `--out-dir=${directory}`,
    "--omit-default-module-path",
    "--remove-name-section",
    "--remove-producers-section",
  ]);
  rmSync(join(directory, `${PROGRAM}.d.ts`), { force: true });
}

if (import.meta.main) buildEngine(GENERATED);
