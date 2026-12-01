import { clearCache, thumbprint as trustbotThumbprint, verify } from "trustbot";
import { beforeEach, describe, expect, it } from "vitest";
import {
  DIRECTORY_CONTENT_TYPE,
  createSigner,
  directoryResponse,
  generateKeyPair,
  keyDirectory,
  parseKey,
  publicKeyOf,
  signBase,
  signatureBase,
  thumbprint,
  type Ed25519Jwk,
} from "../src/index.js";

const AGENT = "https://bot.example";
const DIRECTORY = `${AGENT}/.well-known/http-message-signatures-directory`;

/** A fetch that serves the agent's key directory, as a verifier would download it. */
async function serving(keys: Ed25519Jwk[]) {
  const body = JSON.stringify(await keyDirectory(keys));
  return (async (input: RequestInfo | URL) =>
    String(input) === DIRECTORY ? new Response(body, { headers: { "content-type": DIRECTORY_CONTENT_TYPE } }) : new Response("", { status: 404 })) as typeof fetch;
}

const check = async (request: Request, fetchKeys: typeof fetch) =>
  verify({ ip: "203.0.113.1", request }, { fetch: fetchKeys, signatureAgents: [AGENT] });

beforeEach(() => clearCache());

describe("keys", () => {
  it("generates a key pair whose keyid matches trustbot's thumbprint", async () => {
    const { privateKey, publicKey, keyid } = await generateKeyPair();
    expect(privateKey.d).toBeTypeOf("string");
    expect(publicKey.d).toBeUndefined();
    expect(keyid).toBe(await trustbotThumbprint(publicKey));
    expect(parseKey(JSON.stringify(privateKey))).toEqual(privateKey);
  });

  it("matches the thumbprint ChatGPT publishes", async () => {
    expect(await thumbprint({ kty: "OKP", crv: "Ed25519", x: "P_1c4SX6fCavDcq6FRegWcVvaOKsp_aXHPEN1FcKDIA" })).toBe("ArwjqcCqtA5oxEWkzXGC-To_0A9whHmajCHtfe8I9aY");
  });

  it("rejects things that aren't Ed25519 keys", async () => {
    expect(() => parseKey("nope")).toThrow(/valid JSON/);
    expect(() => parseKey('{"kty":"RSA"}')).toThrow(/Ed25519/);
    const { publicKey } = await generateKeyPair();
    await expect(createSigner({ key: publicKey, agent: AGENT })).rejects.toThrow(/private key/);
    const { privateKey } = await generateKeyPair();
    await expect(createSigner({ key: privateKey, agent: "http://bot.example" })).rejects.toThrow(/https/);
  });
});

describe("RFC 9421", () => {
  it("reproduces the Ed25519 example signature (B.2.6)", async () => {
    // test-key-ed25519 from RFC 9421 appendix B.1.4
    const key: Ed25519Jwk = { kty: "OKP", crv: "Ed25519", x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs", d: "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU" };
    const base = signatureBase(
      {
        method: "POST",
        url: "https://example.com/foo?param=Value&Pet=dog",
        headers: { date: "Tue, 20 Apr 2021 02:07:55 GMT", "content-type": "application/json", "content-length": "18" },
      },
      ["date", "@method", "@path", "@authority", "content-type", "content-length"].map((name) => ({ name })),
      { created: 1618884473, keyid: "test-key-ed25519" },
    );
    expect(await signBase(key, base)).toBe("wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==");
  });
});

describe("signing, verified by trustbot", () => {
  it("signs a request that trustbot verifies", async () => {
    const { privateKey } = await generateKeyPair();
    const signer = await createSigner({ key: privateKey, agent: AGENT });
    const signed = await signer.sign(new Request("https://example.com/pricing?plan=pro"));
    expect(signed.headers.get("signature-agent")).toBe(`"${AGENT}"`);
    expect(signed.headers.get("signature-input")).toMatch(/^sig1=\("@authority" "signature-agent"\);created=\d+;expires=\d+;nonce="[^"]+";keyid="[^"]+";alg="ed25519";tag="web-bot-auth"$/);
    const r = await check(signed, await serving([privateKey]));
    expect(r).toMatchObject({ verdict: "verified", method: "signature" });
  });

  it("signs extra components, the dictionary header form, and a POST with a body", async () => {
    const { privateKey } = await generateKeyPair();
    const signer = await createSigner({ key: privateKey, agent: AGENT, agentHeader: "dictionary", components: ["@method", "@path", "content-type"] });
    const signed = await signer.sign(new Request("https://example.com/api", { method: "POST", body: '{"a":1}', headers: { "content-type": "application/json" } }));
    expect(signed.headers.get("signature-agent")).toBe(`sig1="${AGENT}"`);
    expect(await signed.text()).toBe('{"a":1}');
    const again = await signer.sign(new Request("https://example.com/api", { method: "POST", body: "{}", headers: { "content-type": "application/json" } }));
    expect((await check(again, await serving([privateKey]))).verdict).toBe("verified");
  });

  it("fails verification when the request is changed after signing", async () => {
    const { privateKey } = await generateKeyPair();
    const signer = await createSigner({ key: privateKey, agent: AGENT, components: ["@path"] });
    const signed = await signer.sign(new Request("https://example.com/page"));
    const moved = new Request("https://example.com/admin", { headers: signed.headers });
    expect((await check(moved, await serving([privateKey]))).verdict).toBe("spoofed");
  });

  it("fails verification with someone else's key", async () => {
    const mine = await generateKeyPair();
    const theirs = await generateKeyPair();
    const signer = await createSigner({ key: theirs.privateKey, agent: AGENT });
    const signed = await signer.sign(new Request("https://example.com/"));
    expect((await check(signed, await serving([mine.privateKey]))).verdict).toBe("spoofed");
  });

  it("returns headers for other HTTP clients, and signs fetch", async () => {
    const { privateKey } = await generateKeyPair();
    const signer = await createSigner({ key: JSON.stringify(privateKey), agent: `${AGENT}/ignored/path` });
    expect(signer.agent).toBe(AGENT);
    const headers = await signer.headers({ url: "https://example.com/x" });
    expect(Object.keys(headers).sort()).toEqual(["signature", "signature-agent", "signature-input"]);
    const r = await check(new Request("https://example.com/x", { headers }), await serving([privateKey]));
    expect(r.verdict).toBe("verified");

    const seen: Request[] = [];
    const original = globalThis.fetch;
    globalThis.fetch = (async (req: Request) => (seen.push(req), new Response("ok"))) as typeof fetch;
    try {
      await signer.fetch("https://example.com/y", { headers: { accept: "text/html" } });
    } finally {
      globalThis.fetch = original;
    }
    expect(seen[0]?.headers.get("accept")).toBe("text/html");
    expect(seen[0]?.headers.get("signature")).toMatch(/^sig1=:/);
  });

  it("verifies through a rotation: old and new keys both listed", async () => {
    const old = await generateKeyPair();
    const next = await generateKeyPair();
    const signer = await createSigner({ key: next.privateKey, agent: AGENT });
    const signed = await signer.sign(new Request("https://example.com/"));
    expect((await check(signed, await serving([old.publicKey, next.publicKey]))).verdict).toBe("verified");
  });
});

describe("key directory", () => {
  it("publishes only public keys, with kid and validity", async () => {
    const { privateKey, keyid } = await generateKeyPair();
    const dir = await keyDirectory([privateKey], { nbf: 1, exp: 2 });
    expect(dir.keys).toEqual([{ kty: "OKP", crv: "Ed25519", x: privateKey.x, kid: keyid, nbf: 1, exp: 2 }]);
    expect(JSON.stringify(dir)).not.toContain(privateKey.d!);
    expect(publicKeyOf(privateKey).d).toBeUndefined();
  });

  it("serves a signed directory response", async () => {
    const { privateKey, publicKey, keyid } = await generateKeyPair();
    const res = await directoryResponse(new Request(`${DIRECTORY}`), [privateKey]);
    expect(res.headers.get("content-type")).toBe(DIRECTORY_CONTENT_TYPE);
    const input = res.headers.get("signature-input")!;
    expect(input).toMatch(/^binding0=\("@authority";req\);created=\d+;expires=\d+;keyid="[^"]+";alg="ed25519";tag="http-message-signatures-directory"$/);
    // Check the directory signature by hand.
    const params = input.slice("binding0=".length);
    const base = `"@authority";req: bot.example\n"@signature-params": ${params}`;
    const sig = Uint8Array.from(atob(res.headers.get("signature")!.slice("binding0=:".length, -1)), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: publicKey.x }, { name: "Ed25519" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "Ed25519" }, key, sig, new TextEncoder().encode(base))).toBe(true);
    expect((await res.json()).keys[0].kid).toBe(keyid);
  });
});
