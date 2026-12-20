import { getRandomBytesSync } from "ethereum-cryptography/random";
import { bytesToHex, hexToBytes } from "ethereum-cryptography/utils"

import { IKdfModule, IPbkdf2KdfModule, IScryptKdfModule } from "../types";
import { doPbkdf2 } from "./pbkdf2";
import { doScrypt } from "./scrypt";

// default kdf configurations

export function defaultPbkdfModule(): Pick<IPbkdf2KdfModule, "function" | "params"> {
  return {
    function: "pbkdf2",
    params: {
      dklen: 32,
      c: 262144,
      prf: "hmac-sha256",
      salt: bytesToHex(getRandomBytesSync(32)),
    },
  };
}

export function defaultScryptModule(): Pick<IScryptKdfModule, "function" | "params"> {
  return {
    function: "scrypt",
    params: {
      dklen: 32,
      n: 262144,
      r: 8,
      p: 1,
      salt: bytesToHex(getRandomBytesSync(32)),
    },
  };
}

// kdf parameter bounds
//
// The kdf params of a keystore decide how much work deriving its key costs, and decrypt() has
// to run the kdf before it can verify the checksum. Without upper bounds a keystore can make a
// single decrypt() call take minutes of CPU or tens of GB of memory. The bounds below match
// Lighthouse (eth2_keystore validate_parameters) and leave ample headroom over the defaults used
// by this library and other tooling.

/** Derived key length. EIP-2335 uses exactly 32 bytes: 16 for the cipher key, 16 for the checksum */
const KDF_DKLEN = 32;

/** Maximum pbkdf2 iteration count, ~300x the default of 262144 */
const MAX_PBKDF2_C = 80_000_000;

/** Maximum value of 128 * n * r * p for scrypt, which bounds its CPU time (16x the default params) */
const MAX_SCRYPT_COST = 2 ** 32 - 1;

/** Maximum memory used by scrypt, 128 * r * (n + p + 2) bytes, just under 4 GiB */
const MAX_SCRYPT_MEMORY = 2 ** 32 - 1;

function isPositiveInteger(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) > 0;
}

/**
 * Validate kdf params against upper bounds on the work they cause, throws if they are out of bounds
 */
export function validateKdfParams(mod: Pick<IKdfModule, "function" | "params">): void {
  if (mod.function !== "pbkdf2" && mod.function !== "scrypt") {
    throw new Error("Invalid kdf type");
  }
  if (mod.params.dklen !== KDF_DKLEN) {
    throw new Error(`Invalid kdf dklen ${mod.params.dklen}, must be ${KDF_DKLEN}`);
  }
  if (mod.function === "pbkdf2") {
    const { c } = mod.params as IPbkdf2KdfModule["params"];
    if (!isPositiveInteger(c) || c > MAX_PBKDF2_C) {
      throw new Error(`Invalid pbkdf2 param c ${c}, must be between 1 and ${MAX_PBKDF2_C}`);
    }
  } else {
    const { n, r, p } = mod.params as IScryptKdfModule["params"];
    if (!isPositiveInteger(n) || !isPositiveInteger(r) || !isPositiveInteger(p)) {
      throw new Error(`Invalid scrypt params n=${n} r=${r} p=${p}, must be positive integers`);
    }
    if (128 * n * r * p > MAX_SCRYPT_COST) {
      throw new Error(`Invalid scrypt params n=${n} r=${r} p=${p}, 128 * n * r * p must be at most ${MAX_SCRYPT_COST}`);
    }
    if (128 * r * (n + p + 2) > MAX_SCRYPT_MEMORY) {
      throw new Error(`Invalid scrypt params n=${n} r=${r} p=${p}, 128 * r * (n + p + 2) must be at most ${MAX_SCRYPT_MEMORY}`);
    }
    // RFC 7914: n must be a power of 2 greater than 1. n < 2^25 here, so bitwise ops are safe
    if (n < 2 || (n & (n - 1)) !== 0) {
      throw new Error(`Invalid scrypt param n ${n}, must be a power of 2 greater than 1`);
    }
  }
}

// kdf operations

export async function kdf(mod: IKdfModule, password: Uint8Array): Promise<Uint8Array> {
  validateKdfParams(mod);
  if (mod.function === "pbkdf2") {
    const { salt, c, dklen } = mod.params;
    return await doPbkdf2(hexToBytes(salt), c, dklen, password);
  } else if (mod.function === "scrypt") {
    const { salt, n, p, r, dklen } = mod.params;
    return await doScrypt(hexToBytes(salt), n, p, r, dklen, password);
  } else {
    throw new Error("Invalid kdf type");
  }
}
