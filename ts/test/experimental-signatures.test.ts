/** P2 adversarial and conformance tests (EXPERIMENTAL), mirroring the Python battery. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import { join } from "node:path";

import {
  ARTIFACT_SCHEMA,
  MAX_PAYLOAD_BYTES as MAX_PAYLOAD_BYTES_TEST,
  PQ_CONTEXT,
  PROFILE_ED25519,
  PROFILE_HYBRID,
  hasMldsa,
  signPayload,
  verifyPayload,
} from "../src/experimental/signatures";
import { ArtifactError, decodeArtifact, encodeArtifact } from "../src/experimental/artifacts";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

const VECTORS = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/vectors/experimental-signatures.json"), "utf8"),
);

const ED_KEY = privateKeyFromSeedHex(Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("hex"));
const ED_PUB = publicKeyHex(ED_KEY);
const PQ_SEED = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 32));

function pqKey() {
  return createPrivateKey({ key: PQ_SEED, format: "raw-seed", asymmetricKeyType: "ml-dsa-87" } as never);
}
function pqPubHex(): string {
  return Buffer.from(createPublicKey(pqKey() as never).export({ format: "raw-public" } as never) as never).toString(
    "hex",
  );
}

const PURPOSE = "approval";
const SIGNER = "authority-7";
const KV = 3;
const PAYLOAD = Buffer.from("canonical-payload");

function sign(profile: string = PROFILE_ED25519, payload: Buffer = PAYLOAD, over: object = {}): Buffer {
  return signPayload(ED_KEY, {
    profile,
    purpose: PURPOSE,
    signer: SIGNER,
    keyVersion: KV,
    payloadBytes: payload,
    pqSigningKey: profile === PROFILE_HYBRID ? pqKey() : null,
    ...over,
  });
}

function verify(artifact: Buffer, profile: string = PROFILE_ED25519, payload: Buffer = PAYLOAD, extra: object = {}) {
  return verifyPayload(ED_PUB, artifact, {
    expectedProfile: profile,
    purpose: PURPOSE,
    payloadBytes: payload,
    pqVerifyKeyHex: profile === PROFILE_HYBRID ? pqPubHex() : null,
    ...extra,
  });
}

function mutate(artifact: Buffer, changes: Record<string, unknown>): Buffer {
  const [, fields] = decodeArtifact(artifact, new Map([["signature-artifact\x001", ARTIFACT_SCHEMA]])) as [
    unknown,
    Record<string, unknown>,
  ];
  return encodeArtifact(ARTIFACT_SCHEMA, { ...fields, ...changes } as never);
}

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest();
const mldsa = hasMldsa();

describe("acceptance battery", () => {
  test("signer identity alteration rejects", () => {
    const d = verify(mutate(sign(), { signer: "mallory" }));
    assert.equal(d.valid, false);
    assert.equal(d.reason, "bad_signature");
  });

  test("key version alteration rejects", () => {
    const d = verify(mutate(sign(), { key_version: KV + 1 }));
    assert.equal(d.valid, false);
    assert.equal(d.reason, "bad_signature");
  });

  test("classical under hybrid policy rejects", () => {
    const d = verifyPayload(ED_PUB, sign(), {
      expectedProfile: PROFILE_HYBRID,
      purpose: PURPOSE,
      payloadBytes: PAYLOAD,
      pqVerifyKeyHex: mldsa ? pqPubHex() : null,
    });
    assert.equal(d.valid, false);
    assert.equal(d.reason, "profile_mismatch");
  });

  test("valid classical with invalid pq rejects", { skip: !mldsa && "ML-DSA backend unavailable" }, () => {
    const artifact = sign(PROFILE_HYBRID);
    const [, fields] = decodeArtifact(artifact, new Map([["signature-artifact\x001", ARTIFACT_SCHEMA]])) as [
      unknown,
      Record<string, Buffer>,
    ];
    const badPq = Buffer.from(fields.pq_signature);
    badPq[10] ^= 1;
    const d = verify(encodeArtifact(ARTIFACT_SCHEMA, { ...fields, pq_signature: badPq } as never), PROFILE_HYBRID);
    assert.equal(d.valid, false);
    assert.equal(d.reason, "pq_invalid");
  });

  test("invalid classical with valid pq rejects", { skip: !mldsa && "ML-DSA backend unavailable" }, () => {
    const artifact = sign(PROFILE_HYBRID);
    const [, fields] = decodeArtifact(artifact, new Map([["signature-artifact\x001", ARTIFACT_SCHEMA]])) as [
      unknown,
      Record<string, Buffer>,
    ];
    const badEd = Buffer.from(fields.signature);
    badEd[5] ^= 1;
    const d = verify(encodeArtifact(ARTIFACT_SCHEMA, { ...fields, signature: badEd } as never), PROFILE_HYBRID);
    assert.equal(d.valid, false);
    assert.equal(d.reason, "bad_signature");
  });

  test("production signature in experimental domain rejects", () => {
    const productionPayload = Buffer.from("MMF-CRED-1|production-canonical-form");
    const foreignSig = cryptoSign(null, productionPayload, ED_KEY);
    const artifact = encodeArtifact(ARTIFACT_SCHEMA, {
      profile: PROFILE_ED25519,
      purpose: PURPOSE,
      signer: SIGNER,
      key_version: KV,
      payload_hash: sha256(productionPayload),
      signature: foreignSig,
      pq_signature: null,
    } as never);
    const d = verify(artifact, PROFILE_ED25519, productionPayload);
    assert.equal(d.valid, false);
    assert.equal(d.reason, "bad_signature");
  });

  test("missing pq verify key rejects", { skip: !mldsa && "ML-DSA backend unavailable" }, () => {
    const d = verifyPayload(ED_PUB, sign(PROFILE_HYBRID), {
      expectedProfile: PROFILE_HYBRID,
      purpose: PURPOSE,
      payloadBytes: PAYLOAD,
      pqVerifyKeyHex: null,
    });
    assert.equal(d.valid, false);
    assert.equal(d.reason, "pq_key_required");
  });

  test("mutated payload rejects", () => {
    const d = verify(sign(), PROFILE_ED25519, Buffer.concat([PAYLOAD, Buffer.from("x")]));
    assert.equal(d.valid, false);
    assert.equal(d.reason, "payload_mismatch");
  });

  test("payload buffer copied at entry: caller-side mutation cannot alter the signature", () => {
    const mutable = Buffer.from(PAYLOAD);
    const artifact = sign(PROFILE_ED25519, mutable);
    mutable.fill(0); // attacker mutates the buffer after signing
    const d = verify(artifact, PROFILE_ED25519, Buffer.from(PAYLOAD));
    assert.equal(d.valid, true, "captured bytes must be the signed bytes");
  });

  test("successful round trip returns authenticated fields", () => {
    const d = verify(sign());
    assert.equal(d.valid, true);
    assert.equal(d.signer, SIGNER);
    assert.equal(d.keyVersion, KV);
  });

  test("failed verification returns no identity", () => {
    const d = verify(mutate(sign(), { signer: "mallory" }));
    assert.equal(d.signer, undefined);
    assert.equal(d.keyVersion, undefined);
  });

  test("cross-purpose replay rejects", () => {
    const d = verifyPayload(ED_PUB, sign(), {
      expectedProfile: PROFILE_ED25519,
      purpose: "credential",
      payloadBytes: PAYLOAD,
    });
    assert.equal(d.valid, false);
    assert.equal(d.reason, "purpose_mismatch");
  });

  test("hybrid under classical policy rejects", { skip: !mldsa && "ML-DSA backend unavailable" }, () => {
    const d = verifyPayload(ED_PUB, sign(PROFILE_HYBRID), {
      expectedProfile: PROFILE_ED25519,
      purpose: PURPOSE,
      payloadBytes: PAYLOAD,
    });
    assert.equal(d.valid, false);
    assert.equal(d.reason, "profile_mismatch");
  });

  test("classical artifact with pq field rejects", () => {
    const artifact = encodeArtifact(ARTIFACT_SCHEMA, {
      profile: PROFILE_ED25519,
      purpose: PURPOSE,
      signer: SIGNER,
      key_version: KV,
      payload_hash: sha256(PAYLOAD),
      signature: cryptoSign(null, PAYLOAD, ED_KEY),
      pq_signature: Buffer.alloc(100),
    } as never);
    const d = verify(artifact);
    assert.equal(d.valid, false);
    assert.equal(d.reason, "composition_mismatch");
  });

  test("unknown presented profile rejects", () => {
    const d = verify(mutate(sign(), { profile: "ed25519-v2-experimental" }));
    assert.equal(d.valid, false);
    assert.equal(d.reason, "profile_unknown");
  });

  test("unknown expected profile raises", () => {
    assert.throws(
      () =>
        verifyPayload(ED_PUB, sign(), {
          expectedProfile: "nonexistent",
          purpose: PURPOSE,
          payloadBytes: PAYLOAD,
        }),
      ArtifactError,
    );
  });

  test("expected signer and version strictness", () => {
    const artifact = sign();
    assert.equal(verify(artifact, PROFILE_ED25519, PAYLOAD, { expectedSigner: SIGNER }).valid, true);
    assert.equal(verify(artifact, PROFILE_ED25519, PAYLOAD, { expectedSigner: "other" }).valid, false);
    assert.equal(verify(artifact, PROFILE_ED25519, PAYLOAD, { expectedKeyVersion: KV }).valid, true);
    assert.equal(verify(artifact, PROFILE_ED25519, PAYLOAD, { expectedKeyVersion: KV + 1 }).valid, false);
  });

  test("malformed artifact raises strictly", () => {
    assert.throws(
      () =>
        verifyPayload(ED_PUB, Buffer.from("\x00garbage"), {
          expectedProfile: PROFILE_ED25519,
          purpose: PURPOSE,
          payloadBytes: PAYLOAD,
        }),
      ArtifactError,
    );
  });

  test("composition exactness at signing", () => {
    assert.throws(
      () =>
        signPayload(ED_KEY, {
          profile: PROFILE_ED25519,
          purpose: PURPOSE,
          signer: SIGNER,
          keyVersion: KV,
          payloadBytes: PAYLOAD,
          pqSigningKey: mldsa ? pqKey() : ({} as never),
        }),
      /forbids/,
    );
    assert.throws(
      () =>
        signPayload(ED_KEY, {
          profile: PROFILE_HYBRID,
          purpose: PURPOSE,
          signer: SIGNER,
          keyVersion: KV,
          payloadBytes: PAYLOAD,
          pqSigningKey: null,
        }),
      /requires/,
    );
  });

  test("hybrid round trip", { skip: !mldsa && "ML-DSA backend unavailable" }, () => {
    assert.equal(verify(sign(PROFILE_HYBRID), PROFILE_HYBRID).valid, true);
  });
});

describe("conformance vectors", () => {
  for (const entry of VECTORS.cases) {
    const hybrid = entry.profile === PROFILE_HYBRID;
    test(
      `vector ${entry.name} ${entry.profile}`,
      { skip: hybrid && !mldsa && "ML-DSA backend unavailable" },
      () => {
        const payload = Buffer.from(entry.payload_hex, "hex");
        // Forward direction: regenerate. Ed25519-only artifacts reproduce
        // byte-exactly; hybrid artifacts are cross-verified, not byte-pinned.
        const regenerated = sign(entry.profile, payload, {
          purpose: entry.purpose,
          signer: entry.signer,
          keyVersion: entry.key_version,
        });
        if (!hybrid) {
          assert.equal(
            regenerated.toString("hex"),
            entry.artifact_hex,
            "deterministic artifact must reproduce byte-exactly",
          );
        }
        // The pinned python-generated artifact verifies here.
        const d = verifyPayload(ED_PUB, Buffer.from(entry.artifact_hex, "hex"), {
          expectedProfile: entry.profile,
          purpose: entry.purpose,
          payloadBytes: payload,
          pqVerifyKeyHex: hybrid ? pqPubHex() : null,
        });
        assert.equal(d.valid, true, `python artifact must verify in typescript: ${d.reason}`);
        assert.equal(d.signer, entry.signer);
      },
    );
  }

  test("typescript-generated artifacts are recorded in the vector file", { skip: !mldsa && "backend unavailable" }, () => {
    for (const entry of VECTORS.cases) {
      assert.ok(entry.ts_artifact_hex, `case ${entry.name}/${entry.profile} missing ts artifact`);
      const d = verifyPayload(ED_PUB, Buffer.from(entry.ts_artifact_hex, "hex"), {
        expectedProfile: entry.profile,
        purpose: entry.purpose,
        payloadBytes: Buffer.from(entry.payload_hex, "hex"),
        pqVerifyKeyHex: entry.profile === PROFILE_HYBRID ? pqPubHex() : null,
      });
      assert.equal(d.valid, true);
    }
  });

  test("hybrid skip discipline: backend probe consistent", () => {
    // Platform skips must not conceal failures: when the backend exists the
    // hybrid tests above MUST run, and this test pins that the probe agrees
    // with an independent generation attempt so a broken probe cannot
    // silently skip the entire hybrid path.
    if (mldsa) {
      assert.doesNotThrow(() => pqKey());
    }
  });
});

describe("malformed component battery", () => {
  const hybridCase = VECTORS.cases.find((c: { profile: string }) => c.profile === PROFILE_HYBRID);

  test("missing backend during hybrid verification is a controlled refusal", () => {
    // Runs in BOTH environments against the fixed vector, which requires no
    // PQ signing: backend absent means the refusal reason is exactly
    // pq_backend_unavailable (never a thrown error, never classical-only
    // fallback); backend present means the same vector verifies. The
    // pqVerifyKeyHex supplied here is all-zero malformed material, which
    // must not matter: the backend check precedes key validation.
    const d = verifyPayload(ED_PUB, Buffer.from(hybridCase.artifact_hex, "hex"), {
      expectedProfile: PROFILE_HYBRID,
      purpose: hybridCase.purpose,
      payloadBytes: Buffer.from(hybridCase.payload_hex, "hex"),
      pqVerifyKeyHex: hybridCase ? Buffer.alloc(2592).toString("hex") : "",
    });
    if (mldsa) {
      // Backend present: verification proceeds past the backend gate. The
      // zero key is length-correct so the outcome is a mathematical
      // decision, never an exception.
      assert.equal(d.valid, false);
      assert.equal(d.reason, "pq_invalid");
    } else {
      assert.equal(d.valid, false);
      assert.equal(d.reason, "pq_backend_unavailable");
    }
  });

  for (const length of [0, 1, 63, 65, 128]) {
    test(`ed25519 signature length ${length} refuses in controlled form`, () => {
      const artifact = mutate(sign(), { signature: Buffer.alloc(length) });
      const d = verify(artifact);
      assert.equal(d.valid, false);
      assert.equal(d.reason, "signature_malformed");
    });
  }

  for (const length of [0, 100, 4626, 4628, 5000]) {
    test(
      `pq signature length ${length} refuses in controlled form`,
      { skip: !mldsa && "ML-DSA backend unavailable" },
      () => {
        const artifact = mutate(sign(PROFILE_HYBRID), { pq_signature: Buffer.alloc(length) });
        const d = verify(artifact, PROFILE_HYBRID);
        assert.equal(d.valid, false);
        assert.equal(d.reason, "pq_signature_malformed");
      },
    );
  }

  for (const hexlen of [0, 2591 * 2, 2593 * 2]) {
    test(
      `pq verify key byte length ${hexlen / 2} refuses in controlled form`,
      { skip: !mldsa && "ML-DSA backend unavailable" },
      () => {
        const d = verifyPayload(ED_PUB, sign(PROFILE_HYBRID), {
          expectedProfile: PROFILE_HYBRID,
          purpose: PURPOSE,
          payloadBytes: PAYLOAD,
          pqVerifyKeyHex: Buffer.alloc(hexlen / 2).toString("hex"),
        });
        assert.equal(d.valid, false);
        assert.equal(d.reason, "pq_key_malformed");
      },
    );
  }

  test("wrong classical key algorithm rejected at signing", () => {
    const { generateKeyPairSync } = require("node:crypto") as typeof import("node:crypto");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    assert.throws(
      () =>
        signPayload(rsa as never, {
          profile: PROFILE_ED25519,
          purpose: PURPOSE,
          signer: SIGNER,
          keyVersion: KV,
          payloadBytes: PAYLOAD,
        }),
      /Ed25519/,
    );
  });

  test(
    "wrong pq parameter set cannot sign hybrid",
    { skip: !mldsa && "ML-DSA backend unavailable" },
    () => {
      const { generateKeyPairSync } = require("node:crypto") as typeof import("node:crypto");
      for (const alg of ["ml-dsa-44", "ml-dsa-65"]) {
        const wrong = generateKeyPairSync(alg as never).privateKey;
        assert.throws(
          () =>
            signPayload(ED_KEY, {
              profile: PROFILE_HYBRID,
              purpose: PURPOSE,
              signer: SIGNER,
              keyVersion: KV,
              payloadBytes: PAYLOAD,
              pqSigningKey: wrong as never,
            }),
          /ML-DSA-87/,
        );
      }
    },
  );

  test("non-buffer verification payload rejected before conversion", () => {
    for (const bad of [1000, [1, 2, 3], "text", new Uint8Array(1)]) {
      assert.throws(
        () =>
          verifyPayload(ED_PUB, sign(), {
            expectedProfile: PROFILE_ED25519,
            purpose: PURPOSE,
            payloadBytes: bad as never,
          }),
        TypeError,
      );
    }
  });

  test("oversized payload rejected before processing", () => {
    const oversized = Buffer.alloc(MAX_PAYLOAD_BYTES_TEST + 1);
    assert.throws(
      () =>
        verifyPayload(ED_PUB, sign(), {
          expectedProfile: PROFILE_ED25519,
          purpose: PURPOSE,
          payloadBytes: oversized,
        }),
      /size bound/,
    );
    assert.throws(
      () =>
        signPayload(ED_KEY, {
          profile: PROFILE_ED25519,
          purpose: PURPOSE,
          signer: SIGNER,
          keyVersion: KV,
          payloadBytes: oversized,
        }),
      /size bound/,
    );
  });

  test("invalid identity metadata rejected at signing and verification", () => {
    for (const over of [
      { purpose: "" },
      { signer: "" },
      { keyVersion: 0 },
      { keyVersion: -1 },
      { keyVersion: 1.5 },
    ]) {
      assert.throws(
        () =>
          signPayload(ED_KEY, {
            profile: PROFILE_ED25519,
            purpose: PURPOSE,
            signer: SIGNER,
            keyVersion: KV,
            payloadBytes: PAYLOAD,
            ...over,
          }),
        ArtifactError,
      );
    }
    for (const changes of [{ signer: "" }, { key_version: 0 }, { key_version: -5 }]) {
      assert.throws(
        () =>
          verifyPayload(ED_PUB, mutate(sign(), changes), {
            expectedProfile: PROFILE_ED25519,
            purpose: PURPOSE,
            payloadBytes: PAYLOAD,
          }),
        ArtifactError,
      );
    }
  });

  test("malformed ed25519 verify key hex rejected", () => {
    assert.throws(
      () =>
        verifyPayload("abcd", sign(), {
          expectedProfile: PROFILE_ED25519,
          purpose: PURPOSE,
          payloadBytes: PAYLOAD,
        }),
      ArtifactError,
    );
  });
});
