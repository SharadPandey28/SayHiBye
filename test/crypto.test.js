import { describe, it, expect, beforeAll } from "vitest";
import vm from "node:vm";
import fs from "node:fs";
import { webcrypto } from "node:crypto";
import { TextEncoder, TextDecoder } from "node:util";

// The crypto provider is a browser script (classic <script>), so we load it
// into a VM context with Node's WebCrypto instead of importing it as a module.
let DHProvider, ECDHProvider, CryptoRegistry, CryptoHelpers;

beforeAll(() => {
  const code = fs.readFileSync(
    new URL("../public/crypto/provider.js", import.meta.url),
    "utf8"
  );

  const context = vm.createContext({
    crypto: webcrypto,
    console: { info() {}, table() {}, log() {}, warn() {} },
    TextEncoder,
    TextDecoder,
  });

  vm.runInContext(
    code + "\n;globalThis.__prov = { DHProvider, ECDHProvider, CryptoRegistry, CryptoHelpers };",
    context
  );

  ({ DHProvider, ECDHProvider, CryptoRegistry, CryptoHelpers } = context.__prov);
});

describe("ECDH P-256 provider (default)", () => {
  it("derives the same shared secret on both sides", async () => {
    const alice = new ECDHProvider();
    const bob = new ECDHProvider();

    const a = await alice.generateKeyPair();
    const b = await bob.generateKeyPair();

    const secretA = await alice.computeSecret(b.publicKey, a.privateKey);
    const secretB = await bob.computeSecret(a.publicKey, b.privateKey);

    expect(secretA).toBe(secretB);
    expect(secretA).toMatch(/^[0-9a-f]{64}$/);
  });

  it("encrypts with one side's derived key and decrypts with the other's", async () => {
    const alice = new ECDHProvider();
    const bob = new ECDHProvider();

    const a = await alice.generateKeyPair();
    const b = await bob.generateKeyPair();

    const keyA = await alice.deriveAESKey(await alice.computeSecret(b.publicKey, a.privateKey));
    const keyB = await bob.deriveAESKey(await bob.computeSecret(a.publicKey, b.privateKey));

    const payload = await alice.encrypt("hello from SayHiBye 🔐", keyA);
    expect(payload.iv).toHaveLength(12);
    expect(await bob.decrypt(payload, keyB)).toBe("hello from SayHiBye 🔐");
  });

  it("rejects tampered ciphertext (AES-GCM integrity)", async () => {
    const alice = new ECDHProvider();
    const bob = new ECDHProvider();

    const a = await alice.generateKeyPair();
    const b = await bob.generateKeyPair();
    const key = await bob.deriveAESKey(await bob.computeSecret(a.publicKey, b.privateKey));

    const payload = await alice.encrypt("do not modify", key);
    payload.data[0] ^= 0xff;

    await expect(bob.decrypt(payload, key)).rejects.toThrow();
  });

  it("rejects a malformed peer key", async () => {
    const bob = new ECDHProvider();
    const b = await bob.generateKeyPair();
    await expect(bob.computeSecret("not-a-jwk", b.privateKey)).rejects.toThrow();
    await expect(
      bob.computeSecret(JSON.stringify({ kty: "EC", crv: "P-384" }), b.privateKey)
    ).rejects.toThrow();
  });

  it("produces the same out-of-band session fingerprint on both sides", async () => {
    const alice = new ECDHProvider();
    const bob = new ECDHProvider();
    const a = await alice.generateKeyPair();
    const b = await bob.generateKeyPair();

    const fpA = await alice.sessionFingerprint(a.publicKey, b.publicKey);
    const fpB = await bob.sessionFingerprint(b.publicKey, a.publicKey);

    expect(fpA).toBe(fpB);
    expect(fpA).toMatch(/^[0-9A-F]{2}( [0-9A-F]{2}){4}$/);
  });
});

describe("DH provider (RFC 3526 Group 14, educational)", () => {
  it("uses a 2048-bit modulus and a valid generator", () => {
    const dh = new DHProvider();
    expect(dh._p.toString(2)).toHaveLength(2048);
    expect(dh._g).toBe(2n);
  });

  it("derives the same shared secret on both sides", async () => {
    const alice = new DHProvider();
    const bob = new DHProvider();

    const a = await alice.generateKeyPair();
    const b = await bob.generateKeyPair();

    const secretA = await alice.computeSecret(b.publicKey, a.privateKey);
    const secretB = await bob.computeSecret(a.publicKey, b.privateKey);

    expect(secretA).toBe(secretB);
    expect(secretA).toHaveLength(512);
  });

  it("round-trips a message through HKDF + AES-GCM", async () => {
    const alice = new DHProvider();
    const bob = new DHProvider();

    const a = await alice.generateKeyPair();
    const b = await bob.generateKeyPair();

    const keyA = await alice.deriveAESKey(await alice.computeSecret(b.publicKey, a.privateKey));
    const keyB = await bob.deriveAESKey(await bob.computeSecret(a.publicKey, b.privateKey));

    const payload = await alice.encrypt("group 14 test", keyA);
    expect(await bob.decrypt(payload, keyB)).toBe("group 14 test");
  });

  it("rejects invalid public keys (0, 1, p-1, out-of-subgroup)", async () => {
    const dh = new DHProvider();
    const a = await dh.generateKeyPair();

    await expect(dh.computeSecret("0", a.privateKey)).rejects.toThrow();
    await expect(dh.computeSecret("1", a.privateKey)).rejects.toThrow();
    await expect(dh.computeSecret((dh._p - 1n).toString(16), a.privateKey)).rejects.toThrow();
    await expect(dh.computeSecret("zzzz", a.privateKey)).rejects.toThrow();

    // A raw value outside the prime-order subgroup must be rejected too.
    const generator = 3n; // 3 is a non-residue for this group with high probability
    const subgroupCheck = dh._modExp(generator, (dh._p - 1n) / 2n, dh._p);
    if (subgroupCheck !== 1n) {
      await expect(
        dh.computeSecret(generator.toString(16), a.privateKey)
      ).rejects.toThrow();
    }
  });
});

describe("CryptoRegistry", () => {
  it("defaults to ECDH (production) and exposes DH as a learning mode", () => {
    expect(CryptoRegistry.activeName).toBe("ecdh");
    expect(CryptoRegistry.provider.metadata.name).toBe("ECDHProvider");
    expect(CryptoRegistry.list()).toEqual(["dh", "ecdh"]);
  });

  it("hash-to-bytes helper rejects malformed hex", () => {
    expect(() => CryptoHelpers.hexToBytes("abc")).toThrow();
    expect(() => CryptoHelpers.hexToBytes("zz")).toThrow();
    expect(Array.from(CryptoHelpers.hexToBytes("00ff"))).toEqual([0, 255]);
  });
});
