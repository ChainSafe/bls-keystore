import { expect } from "chai";
import { hexToBytes } from "ethereum-cryptography/utils";

import {
  create,
  decrypt,
  verifyPassword,
  isValidKeystore,
  validateKeystore,
  validateKdfParams,
  defaultPbkdfModule,
  defaultScryptModule,
  Keystore,
  IKeystore,
} from "../src"
import {normalizePassword} from "../lib/password";

describe("BLS12-381 Keystore Test", () => {
  it("Roundtrip should work", async function () {
    this.timeout(10000)
    const testKeystore = await create("test", new Uint8Array(32), new Uint8Array(48), "");
    expect(isValidKeystore(testKeystore)).to.be.true;
    expect(await verifyPassword(testKeystore, "test")).to.be.true;
  });
});

describe("Known Test Vectors", () => {
  it("Should be able to encrypt/decrypt Pbkdf2 keystores", async function () {
    this.timeout(100000)
    const keystores = [
      require('./vectors/pbkdf2-0.json'),
      require('./vectors/pbkdf2-0.json'),
    ];
    for (const keystore of keystores) {
      const password = keystore.password;
      const secret = hexToBytes(keystore.secret.slice(2));

      expect(isValidKeystore(keystore)).to.be.true;
      expect(await verifyPassword(keystore, password)).to.be.true;
      expect(await decrypt(keystore, password)).to.deep.equal(secret);
    }
  });

  it("Should be able to encrypt/decrypt Scrypt keystores", async function () {
    this.timeout(100000)
    const keystores = [
      require('./vectors/scrypt-0.json'),
      require('./vectors/scrypt-1.json'),
    ];
    for (const keystore of keystores) {
      const password = keystore.password;
      const secret = hexToBytes(keystore.secret.slice(2));

      expect(isValidKeystore(keystore)).to.be.true;
      expect(await verifyPassword(keystore, password)).to.be.true;
      expect(await decrypt(keystore, password)).to.deep.equal(secret);
    }
  });
});

describe("Password Normalize Tests", () => {
  it("should filter out unaccepted control codes from Uint8Array", function() {
    //C1 codes lie between 0x00 - 0x1F (inclusive) | 0 - 31
    const codeBetween0x00And0x1F = [...Array(32).keys()]
    //C1 codes lie between 0x80 and 0x9F (inclusive) | 128 - 159
    const codeBetween0x80And0x9F = [...Array(32).keys()].map(code => code + 128)
    const passWithIllegalControl = new Uint8Array(
      [103, ...codeBetween0x00And0x1F, ...codeBetween0x80And0x9F, 111]
    )

    const normalizedPassword = normalizePassword(passWithIllegalControl)
    expect(normalizedPassword).to.be.deep.equal(new Uint8Array([103, 111]), "Unaccepted control codes should be filtered out of password Uint8Array")
  })

  it("should filter out unaccepted control codes from string", function() {
    //C1 codes lie between 0x00 - 0x1F (inclusive) | 0 - 31
    const codeBetween0x00And0x1F = [...Array(32).keys()]
    const passWithIllegalControl = new TextDecoder().decode(new Uint8Array(
        [103, ...codeBetween0x00And0x1F, 32, 111] // 32 represents space which is acceptable
    ));

    const normalizedPassword = new TextDecoder().decode(normalizePassword(passWithIllegalControl))
    expect(normalizedPassword).to.equal("g o", "Unaccepted control codes should be filtered out of password string")
  })
})

describe("KDF parameter bounds", () => {
  const scrypt = (n: number, r: number, p: number, dklen = 32) => ({
    function: "scrypt" as const,
    params: {dklen, n, r, p, salt: "00".repeat(32)},
    message: "" as const,
  });
  const pbkdf2 = (c: number, dklen = 32) => ({
    function: "pbkdf2" as const,
    params: {dklen, c, prf: "hmac-sha256" as const, salt: "00".repeat(32)},
    message: "" as const,
  });
  // Shaped like a real keystore, the checksum never matches. With unbounded params the kdf
  // would run for seconds before failing with "Invalid password".
  const keystoreWithKdf = (kdf: IKeystore["crypto"]["kdf"]): IKeystore => ({
    version: 4,
    uuid: "00000000-0000-0000-0000-000000000000",
    path: "",
    pubkey: "00".repeat(48),
    crypto: {
      kdf,
      checksum: {function: "sha256", params: {}, message: "00".repeat(32)},
      cipher: {function: "aes-128-ctr", params: {iv: "00".repeat(16)}, message: "00".repeat(32)},
    },
  });

  it("should accept default and test vector params", function () {
    validateKdfParams(defaultPbkdfModule());
    validateKdfParams(defaultScryptModule());
    for (const name of ["pbkdf2-0", "pbkdf2-1", "scrypt-0", "scrypt-1"]) {
      validateKdfParams(require(`./vectors/${name}.json`).crypto.kdf);
    }
  });

  it("should accept params at the bounds", function () {
    validateKdfParams(pbkdf2(80_000_000));
    validateKdfParams(scrypt(2 ** 21, 8, 1)); // 2 GiB
    validateKdfParams(scrypt(2 ** 22, 7, 1)); // 3.5 GiB
    validateKdfParams(scrypt(2 ** 18, 8, 15));
  });

  const invalid: [string, IKeystore["crypto"]["kdf"]][] = [
    ["scrypt n too large", scrypt(2 ** 22, 8, 1)],
    ["scrypt r too large", scrypt(2 ** 18, 128, 1)],
    ["scrypt p too large", scrypt(2 ** 14, 8, 2 ** 15)],
    ["scrypt n zero", scrypt(0, 8, 1)],
    ["scrypt n not a power of 2", scrypt(3 * 2 ** 16, 8, 1)],
    ["scrypt p zero", scrypt(2 ** 18, 8, 0)],
    ["scrypt dklen too large", scrypt(2 ** 18, 8, 1, 2 ** 30)],
    ["scrypt dklen too small", scrypt(2 ** 18, 8, 1, 16)],
    ["pbkdf2 c too large", pbkdf2(80_000_001)],
    ["pbkdf2 c zero", pbkdf2(0)],
    ["pbkdf2 c not an integer", pbkdf2(1.5)],
    ["pbkdf2 dklen too large", pbkdf2(262144, 512)],
    ["scrypt memory too large for small n", scrypt(4, 2 ** 23 - 1, 1)],
    ["scrypt n as string", scrypt("262144" as unknown as number, 8, 1)],
    ["pbkdf2 c NaN", pbkdf2(NaN)],
    ["pbkdf2 c Infinity", pbkdf2(Infinity)],
    ["unknown kdf function", {...pbkdf2(262144), function: "argon2"} as unknown as IKeystore["crypto"]["kdf"]],
  ];

  for (const [name, kdf] of invalid) {
    it(`should reject ${name} before running the kdf`, async function () {
      const keystore = keystoreWithKdf(kdf);
      let expected = "";
      try {
        validateKdfParams(kdf);
      } catch (e) {
        expected = (e as Error).message;
      }
      expect(expected).to.match(/^Invalid (kdf|pbkdf2|scrypt)/);
      const paths = [
        () => decrypt(keystore, "test"),
        () => verifyPassword(keystore, "test"),
        // Constructor path skips schema validation
        () => new Keystore(keystore).decrypt("test"),
        () => create("test", new Uint8Array(32), new Uint8Array(48), "", null, kdf),
      ];
      for (const [i, fn] of paths.entries()) {
        let error: Error | undefined;
        try {
          await fn();
        } catch (e) {
          error = e as Error;
        }
        expect(error?.message).to.equal(expected, `path ${i}`);
      }
    });
  }
});
