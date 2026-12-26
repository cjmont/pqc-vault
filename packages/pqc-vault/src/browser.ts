/**
 * What a bundler that builds for a browser gets for `import "pqc-vault"`.
 *
 * "pqc-vault" is the Node.js entry: it loads a native addon and resolves to
 * Node `Buffer`s, neither of which a browser has. The browser entry is
 * "pqc-vault/web". Mapping one name to the other would make the same import
 * return a different byte type depending on where it runs, and
 * `(await open(...)).toString()` would be text on the server and a list of
 * numbers in the page. So the name is not mapped: every function here rejects
 * and says which import to use.
 */

import { PqcVaultError } from "./shared.js";

export { PqcVaultError } from "./shared.js";

function unavailable(): Promise<never> {
  return Promise.reject(
    new PqcVaultError(
      "ERR_PQC_UNSUPPORTED",
      'the "pqc-vault" entry is the Node.js build and does not run in a browser: import from "pqc-vault/web"',
    ),
  );
}

export const generateKeypair = unavailable;
export const seal = unavailable;
export const open = unavailable;
export const generateSigningKeypair = unavailable;
export const sign = unavailable;
export const verify = unavailable;
export const publicKeyFromSecret = unavailable;
