import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { GENERATED, REPOSITORY } from "./engine-files.ts";

export async function* exoscan(options: string[], folders: string[]): AsyncGenerator<string> {
  const scanner = spawn(
    "cargo",
    [
      ...["run", "--release", "--locked", "--quiet", "--package=exoscan", "--"],
      ...["--rules", GENERATED, ...options],
      ...folders.flatMap((folder) => ["--folder", folder]),
    ],
    { cwd: REPOSITORY, stdio: ["ignore", "pipe", "inherit"] },
  );
  const ended = new Promise<void>((resolve, reject) => {
    scanner.on("error", reject);
    scanner.on("close", (code) =>
      code === 0 ? resolve() : reject(new Error(`exoscan ended with code ${code}`)),
    );
  });
  yield* createInterface({ input: scanner.stdout });
  await ended;
}
