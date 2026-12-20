# @ChainSafe/bls-keystore

![npm](https://img.shields.io/npm/v/@chainsafe/bls-keystore)
![Discord](https://img.shields.io/discord/593655374469660673?color=blue&label=Discord&logo=discord)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
![es-version](https://img.shields.io/badge/ES-2015-yellow)
![node-version](https://img.shields.io/badge/node-10.x-green)

> Typescript implementation of [EIP 2335](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-2335.md) for node and browser.

### How to use?

Functional interface
```typescript
import {
  IKeystore,
  create,
  decrypt,
  verifyPassword,
  isValidKeystore,
  validateKeystore,
} from "@chainsafe/bls-keystore";

// encrypt private key
const password: string | Uint8Array = "SomePassword123"; 
const privateKey: Uint8Array = ...;
const publicKey: Uint8Array = ...;
const path: string = "m/12381/60/0/0";

// keystore is an `object` that follows the EIP-2335 schema
const keystore: IKeystore = await create(password, privateKey, publicKey, path);

// verify password
await verifyPassword(keystore, password); //true | false

// decrypt
const decryptedPrivateKey: Uint8Array = await decrypt(keystore, password);

// convert to string
JSON.stringify(keystore); //string

// determine if unsanitized data fits the EIP-2335 schema
const data: unknown = ...;
isValidKeystore(data); // true | false

validateKeystore(data); // throws if invalid
```

Class-based interface
```typescript
import {
  Keystore,
} from "@chainsafe/bls-keystore";

// encrypt private key
const password: string | Uint8Array = "SomePassword123"; 
const privateKey: Uint8Array = ...;
const publicKey: Uint8Array = ...;
const path: string = "m/12381/60/0/0";

// keystore is a `Keystore` instance that follows the EIP-2335 schema with additional convenience methods
const keystore: Keystore = await Keystore.create(password, privateKey, publicKey, path);

// verify password
await keystore.verifyPassword(password); //true | false

// decrypt
const decryptedPrivateKey: Uint8Array = await keystore.decrypt(password);

// convert to string
keystore.stringify(); //string

// determine if unsanitized data fits the EIP-2335 schema
const data: unknown = ...;
Keystore.fromObject(data); // returns a Keystore or throws if data is invalid
```

### KDF parameter limits

`create`, `decrypt` and `verifyPassword` reject kdf params outside the limits below before running the kdf, so a keystore cannot make key derivation use unbounded CPU or memory. The limits are the same as in Lighthouse and leave ample headroom over the defaults (scrypt `n=262144, r=8, p=1`, pbkdf2 `c=262144`).

- `dklen` must be 32
- pbkdf2: `1 <= c <= 80000000`
- scrypt: `n` is a power of 2 greater than 1, `r >= 1`, `p >= 1`, `128 * n * r * p < 2^32` (bounds CPU time) and `128 * r * (n + p + 2) < 2^32` (memory used by scrypt, under 4 GiB)

Use `validateKdfParams(keystore.crypto.kdf)` to check a keystore up front.

For key derivation checkout [@chainsafe/bls-keygen](https://github.com/ChainSafe/bls-keygen)

### Contribute

- get yarn
- yarn install
- yarn test
