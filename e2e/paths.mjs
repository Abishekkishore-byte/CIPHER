// Where the end-to-end suites find the build and keep their scratch work.
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

export const REPO = join(dirname(fileURLToPath(import.meta.url)), "..").replace(/\\/g, "/");
export const WORK = (process.env.CIPHER_E2E_DIR || `${REPO}/target/e2e`).replace(/\\/g, "/");
export const BIN = (process.env.CIPHER_BIN || `${REPO}/target/release/cipher.exe`).replace(/\\/g, "/");
export const APP = (process.env.CIPHER_APP || `${REPO}/target/release/CIPHER Desktop.exe`).replace(/\\/g, "/");
export const FIXTURE = `${REPO}/crates/mcp/tests/fixtures/server.py`;
