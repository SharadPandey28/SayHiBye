// ═══════════════════════════════════════════════════════════════════════════
//  CRYPTO PROVIDER PATTERN
//  ─────────────────────────────────────────────────────────────────────────
//  The app layer never touches raw crypto primitives directly.
//  It only calls methods on the active CryptoProvider.
//
//  To switch algorithms:
//    1. Add a class that extends CryptoProvider
//    2. Implement the interface
//    3. Change one line at the bottom: CryptoRegistry.setActive("ecdh")
//
//  Interface (all async):
//    generateKeyPair() → { publicKey: string, privateKey: any }
//    computeSecret(peerPublicKey, privateKey) → string (hex)
//    deriveAESKey(sharedSecretHex) → CryptoKey (AES-256-GCM)
//    encrypt(plaintext, aesKey) → { iv: number[], data: number[] }
//    decrypt(payload, aesKey) → string
//    fingerprint(publicKey) → string (short human-verifiable digest)
//    sessionFingerprint(a, b) → string (same value on both sides)
//    get metadata() → { name, keyExchange, kdf, cipher, pfsEnabled }
// ═══════════════════════════════════════════════════════════════════════════

class CryptoProvider {
  async generateKeyPair() { throw new Error("generateKeyPair() not implemented"); }
  async computeSecret(_peerPublicKey, _privateKey) { throw new Error("computeSecret() not implemented"); }
  async deriveAESKey(_sharedSecret) { throw new Error("deriveAESKey() not implemented"); }
  async encrypt(_plaintext, _aesKey) { throw new Error("encrypt() not implemented"); }
  async decrypt(_payload, _aesKey) { throw new Error("decrypt() not implemented"); }
  async fingerprint(_publicKey) { throw new Error("fingerprint() not implemented"); }
  async sessionFingerprint(_a, _b) { throw new Error("sessionFingerprint() not implemented"); }
  get metadata() {
    return { name: "base", keyExchange: "none", kdf: "none", cipher: "none", pfsEnabled: false };
  }
}

// ─────────────────────────────────────────────────────────────────────────
//  SHARED HELPERS
// ─────────────────────────────────────────────────────────────────────────
const CryptoHelpers = {
  // 96-bit random IV. Never reuse an IV with the same key.
  generateIV() {
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    if (iv.every((b) => b === 0)) throw new Error("IV generation failed: all-zero IV rejected");
    return iv;
  },

  async aesGcmEncrypt(plaintext, aesKey) {
    const iv = CryptoHelpers.generateIV();
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      aesKey,
      new TextEncoder().encode(plaintext)
    );
    return { iv: Array.from(iv), data: Array.from(new Uint8Array(ciphertext)) };
  },

  async aesGcmDecrypt({ iv, data }, aesKey) {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(iv) },
      aesKey,
      new Uint8Array(data)
    );
    return new TextDecoder().decode(decrypted);
  },

  async importAesKey(rawBytes) {
    return crypto.subtle.importKey("raw", rawBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  },

  hexToBytes(hex) {
    const clean = String(hex).replace(/^0x/i, "");
    if (!/^[0-9a-f]+$/i.test(clean) || clean.length % 2 !== 0) {
      throw new Error("Invalid hex string");
    }
    return Uint8Array.from(clean.match(/.{2}/g).map((h) => parseInt(h, 16)));
  },

  toHex(bytes) {
    return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
  },

  // 5 bytes → "A1 B2 C3 D4 E5". Short enough to read aloud.
  fingerprintFromBytes(bytes) {
    return Array.from(bytes.slice(0, 5))
      .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
      .join(" ");
  },

  async fingerprint(publicKey) {
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`sayhibye/fp/v1|${publicKey}`)
    );
    return CryptoHelpers.fingerprintFromBytes(new Uint8Array(digest));
  },

  // Short Authentication String: both sides hash the two public keys in
  // sorted order, so they derive the SAME value. This is what users compare
  // out-of-band to detect a man-in-the-middle.
  async sessionFingerprint(a, b) {
    const [first, second] = [String(a), String(b)].sort();
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`sayhibye/sas/v1|${first}|${second}`)
    );
    return CryptoHelpers.fingerprintFromBytes(new Uint8Array(digest));
  },
};

// ─────────────────────────────────────────────────────────────────────────
//  PROVIDER 1: DHProvider
//
//  Key exchange : Diffie-Hellman, RFC 3526 Group 14 (2048-bit MODP)
//  KDF          : HKDF-SHA-256
//  Cipher       : AES-256-GCM
//  PFS          : Yes — a fresh key pair per session
//
//  Group 14 is a safe prime, g = 2 generates the prime-order subgroup.
//  Peer keys are validated (range + subgroup) to reject invalid-key attacks.
// ─────────────────────────────────────────────────────────────────────────
class DHProvider extends CryptoProvider {
  constructor() {
    super();

    // RFC 3526, 2048-bit MODP group (Group 14), g = 2
    this._p = BigInt("0x" + [
      "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
      "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
      "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
      "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
      "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
      "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
      "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
      "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
      "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
      "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
      "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    ].join(""));

    this._g = 2n;
    this._secretHexLength = 512; // 2048-bit shared secret
  }

  get metadata() {
    return {
      name: "DHProvider",
      keyExchange: "Diffie-Hellman (RFC 3526 Group 14, 2048-bit)",
      kdf: "HKDF-SHA-256",
      cipher: "AES-256-GCM",
      pfsEnabled: true,
      note: "Educational DH mode. ECDH P-256 is the production default.",
    };
  }

  async generateKeyPair() {
    // 256 bytes of CSPRNG output → private exponent in [2, p-2]
    const bytes = new Uint8Array(256);
    crypto.getRandomValues(bytes);
    let k = 0n;
    for (const b of bytes) k = (k << 8n) | BigInt(b);

    const privateKey = (k % (this._p - 3n)) + 2n;
    const publicKey = this._modExp(this._g, privateKey, this._p);

    return {
      publicKey: publicKey.toString(16),
      privateKey, // BigInt — never leaves the client
    };
  }

  async computeSecret(peerPublicKeyStr, privateKey) {
    const clean = String(peerPublicKeyStr || "").replace(/^0x/i, "");
    if (!/^[0-9a-f]{1,512}$/i.test(clean)) {
      throw new Error("Invalid peer public key encoding");
    }

    const peer = BigInt("0x" + clean);

    // Reject 0, 1, p-1 and anything outside the group
    if (peer <= 1n || peer >= this._p - 1n) {
      throw new Error("Peer public key out of range");
    }

    // Group 14 is a safe prime and g=2 is a quadratic residue:
    // y must be in the prime-order subgroup, i.e. y^((p-1)/2) = 1.
    if (this._modExp(peer, (this._p - 1n) / 2n, this._p) !== 1n) {
      throw new Error("Peer public key outside the subgroup");
    }

    const secret = this._modExp(peer, privateKey, this._p);
    return secret.toString(16).padStart(this._secretHexLength, "0");
  }

  async deriveAESKey(sharedSecretHex) {
    const raw = CryptoHelpers.hexToBytes(sharedSecretHex);
    const baseKey = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);

    return crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: new TextEncoder().encode("sayhibye/dh/aes-gcm/v1"),
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async encrypt(plaintext, aesKey) {
    return CryptoHelpers.aesGcmEncrypt(plaintext, aesKey);
  }

  async decrypt(payload, aesKey) {
    return CryptoHelpers.aesGcmDecrypt(payload, aesKey);
  }

  fingerprint(publicKey) {
    return CryptoHelpers.fingerprint(publicKey);
  }

  sessionFingerprint(a, b) {
    return CryptoHelpers.sessionFingerprint(a, b);
  }

  // ── Internal: modular exponentiation ──────────────────────────────────
  _modExp(base, exp, mod) {
    let result = 1n;
    base = base % mod;
    while (exp > 0n) {
      if (exp % 2n === 1n) result = (result * base) % mod;
      base = (base * base) % mod;
      exp >>= 1n;
    }
    return result;
  }
}

// ─────────────────────────────────────────────────────────────────────────
//  PROVIDER 2: ECDHProvider  (production default)
//
//  Key exchange : ECDH P-256 (WebCrypto native)
//  KDF          : HKDF-SHA-256
//  Cipher       : AES-256-GCM
//  PFS          : Yes — a fresh key pair per session
// ─────────────────────────────────────────────────────────────────────────
class ECDHProvider extends CryptoProvider {
  get metadata() {
    return {
      name: "ECDHProvider",
      keyExchange: "ECDH P-256 (WebCrypto)",
      kdf: "HKDF-SHA-256",
      cipher: "AES-256-GCM",
      pfsEnabled: true,
      note: "~128-bit security with compact keys. Production default.",
    };
  }

  async generateKeyPair() {
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true, // extractable: needed to export the public key
      ["deriveKey", "deriveBits"]
    );

    const publicKeyJwk = JSON.stringify(
      await crypto.subtle.exportKey("jwk", keyPair.publicKey)
    );

    return {
      publicKey: publicKeyJwk,
      privateKey: keyPair.privateKey, // CryptoKey — never leaves the client
    };
  }

  async computeSecret(peerPublicKeyStr, privateKey) {
    let jwk;
    try {
      jwk = JSON.parse(peerPublicKeyStr);
    } catch {
      throw new Error("Invalid peer public key");
    }
    if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256") {
      throw new Error("Peer public key must be an EC P-256 JWK");
    }

    const peerPublicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );

    const sharedBits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: peerPublicKey },
      privateKey,
      256
    );

    return CryptoHelpers.toHex(new Uint8Array(sharedBits));
  }

  async deriveAESKey(sharedSecretHex) {
    const raw = CryptoHelpers.hexToBytes(sharedSecretHex);
    const baseKey = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);

    return crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: new TextEncoder().encode("sayhibye/ecdh/aes-gcm/v1"),
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async encrypt(plaintext, aesKey) {
    return CryptoHelpers.aesGcmEncrypt(plaintext, aesKey);
  }

  async decrypt(payload, aesKey) {
    return CryptoHelpers.aesGcmDecrypt(payload, aesKey);
  }

  fingerprint(publicKey) {
    return CryptoHelpers.fingerprint(publicKey);
  }

  sessionFingerprint(a, b) {
    return CryptoHelpers.sessionFingerprint(a, b);
  }
}

// ─────────────────────────────────────────────────────────────────────────
//  CRYPTO REGISTRY — single source of truth for the active provider
// ─────────────────────────────────────────────────────────────────────────
const CryptoRegistry = (() => {
  const _providers = {
    dh: () => new DHProvider(),
    ecdh: () => new ECDHProvider(),
  };

  let _active = null;
  let _activeName = "";

  return {
    setActive(name) {
      if (!_providers[name]) {
        throw new Error(
          `Unknown crypto provider: "${name}". Available: ${Object.keys(_providers).join(", ")}`
        );
      }
      _active = _providers[name]();
      _activeName = name;
      console.info(`[CryptoRegistry] Active provider: ${_active.metadata.name}`);
      console.table(_active.metadata);
    },

    get provider() {
      if (!_active) {
        throw new Error("CryptoRegistry: no provider set. Call CryptoRegistry.setActive() first.");
      }
      return _active;
    },

    get activeName() { return _activeName; },

    // Useful for a future UI toggle
    list() { return Object.keys(_providers); },
  };
})();

// ═══════════════════════════════════════════════════════════════════════════
//  ACTIVE ALGORITHM
//  ECDH P-256 is the production default. Switch to "dh" to show the
//  classic Diffie-Hellman flow in the UI — nothing else changes.
// ═══════════════════════════════════════════════════════════════════════════
CryptoRegistry.setActive("ecdh");

// Also expose it as a window property for other classic scripts.
if (typeof window !== "undefined") window.CryptoRegistry = CryptoRegistry;
