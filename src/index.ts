// Web Bot Auth for the bot's side: sign outgoing requests with HTTP Message Signatures (RFC 9421)
// and serve the public keys at /.well-known/http-message-signatures-directory.

declare const __VERSION__: string;
/** Version of this package. */
export const version: string = typeof __VERSION__ === "string" ? __VERSION__ : "0.0.0-dev";

export const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
export const DIRECTORY_CONTENT_TYPE = "application/http-message-signatures-directory+json";

/** An Ed25519 key as a JSON Web Key. A private key has `d`; its public half doesn't. */
export interface Ed25519Jwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  d?: string;
  kid?: string;
  nbf?: number;
  exp?: number;
  [extra: string]: unknown;
}

export interface KeyPair {
  /** Keep this secret: store it in an environment variable or a secrets manager. */
  privateKey: Ed25519Jwk;
  /** Publish this one in your key directory. */
  publicKey: Ed25519Jwk;
  /** The key's id: its RFC 7638 thumbprint, which verifiers match against `keyid`. */
  keyid: string;
}

const enc = new TextEncoder();
const b64 = (bytes: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const b64url = (bytes: ArrayBuffer | Uint8Array) => b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const quote = (s: string) => `"${s.replace(/[\\"]/g, "\\$&")}"`;

function assertKey(jwk: unknown, needPrivate: boolean): asserts jwk is Ed25519Jwk {
  const k = jwk as Partial<Ed25519Jwk> | undefined;
  if (!k || k.kty !== "OKP" || k.crv !== "Ed25519" || typeof k.x !== "string") {
    throw new TypeError("Expected an Ed25519 key as a JWK: { kty: \"OKP\", crv: \"Ed25519\", x, d }. Create one with generateKeyPair().");
  }
  if (needPrivate && typeof k.d !== "string") throw new TypeError("This is a public key. Signing needs the private key, which has a \"d\" field.");
}

/** The public half of a key, without the private `d`. */
export function publicKeyOf(jwk: Ed25519Jwk): Ed25519Jwk {
  assertKey(jwk, false);
  const { d: _d, key_ops: _ops, ext: _ext, ...pub } = jwk as Ed25519Jwk & { key_ops?: unknown; ext?: unknown };
  return pub as Ed25519Jwk;
}

/** RFC 7638 thumbprint of an Ed25519 key: the `keyid` Web Bot Auth uses. */
export async function thumbprint(jwk: Ed25519Jwk): Promise<string> {
  assertKey(jwk, false);
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return b64url(await crypto.subtle.digest("SHA-256", enc.encode(canonical)));
}

/** A new Ed25519 key pair for signing. */
export async function generateKeyPair(): Promise<KeyPair> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const priv = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as Ed25519Jwk;
  const privateKey: Ed25519Jwk = { kty: "OKP", crv: "Ed25519", x: priv.x, d: priv.d };
  const publicKey = publicKeyOf(privateKey);
  return { privateKey, publicKey, keyid: await thumbprint(publicKey) };
}

/** Parse a key from a JSON string, e.g. an environment variable. */
export function parseKey(json: string): Ed25519Jwk {
  let key: unknown;
  try {
    key = JSON.parse(json);
  } catch {
    throw new TypeError("The key isn't valid JSON. Use the JSON from generateKeyPair() or `npx @trustbot/sign keygen`.");
  }
  assertKey(key, false);
  return key;
}

// ── Signature base (RFC 9421 section 2) ──────────────────────────────────────────────────────

export interface SignParams {
  created?: number;
  expires?: number;
  nonce?: string;
  keyid?: string;
  alg?: string;
  tag?: string;
}

interface Target {
  method: string;
  url: URL;
  headers: Headers;
}

/** A component identifier, e.g. `"@authority"` or `"signature-agent";key="sig1"`. */
export interface Component {
  name: string;
  /** Dictionary member, for a header that's a Structured Fields dictionary. */
  key?: string;
  /** For a response: take the component from the request (the `;req` flag). */
  req?: boolean;
}

const componentId = (c: Component) => `${quote(c.name)}${c.key !== undefined ? `;key=${quote(c.key)}` : ""}${c.req ? ";req" : ""}`;

function componentValue(c: Component, t: Target): string {
  switch (c.name) {
    case "@method":
      return t.method.toUpperCase();
    case "@authority":
      return t.url.host.toLowerCase();
    case "@scheme":
      return t.url.protocol.slice(0, -1).toLowerCase();
    case "@target-uri":
      return t.url.href;
    case "@path":
      return t.url.pathname || "/";
    case "@query":
      return t.url.search || "?";
    case "@request-target":
      return (t.url.pathname || "/") + t.url.search;
  }
  if (c.name.startsWith("@")) throw new TypeError(`Unsupported component ${c.name}`);
  const raw = t.headers.get(c.name);
  if (raw === null) throw new TypeError(`Can't sign header "${c.name}": the request doesn't have it`);
  if (c.key === undefined) return raw.trim();
  // Only dictionaries of strings are supported for ;key, which is what Signature-Agent uses.
  const member = new RegExp(`(?:^|,)\\s*${c.key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}=("(?:[^"\\\\]|\\\\.)*")`).exec(raw);
  if (!member) throw new TypeError(`Header "${c.name}" has no member "${c.key}"`);
  return member[1]!;
}

function serializeParams(p: SignParams): string {
  let out = "";
  if (p.created !== undefined) out += `;created=${p.created}`;
  if (p.expires !== undefined) out += `;expires=${p.expires}`;
  if (p.nonce !== undefined) out += `;nonce=${quote(p.nonce)}`;
  if (p.keyid !== undefined) out += `;keyid=${quote(p.keyid)}`;
  if (p.alg !== undefined) out += `;alg=${quote(p.alg)}`;
  if (p.tag !== undefined) out += `;tag=${quote(p.tag)}`;
  return out;
}

/** The serialized `Signature-Input` member value, e.g. `("@authority");created=…;keyid="…"`. */
export function signatureParams(components: readonly Component[], params: SignParams): string {
  return `(${components.map(componentId).join(" ")})${serializeParams(params)}`;
}

/** The exact text that gets signed, for a request with these components and parameters. */
export function signatureBase(request: { method: string; url: string; headers: HeadersInit }, components: readonly Component[], params: SignParams): string {
  const t: Target = { method: request.method, url: new URL(request.url), headers: new Headers(request.headers) };
  const lines = components.map((c) => `${componentId(c)}: ${componentValue(c, t)}`);
  lines.push(`"@signature-params": ${signatureParams(components, params)}`);
  return lines.join("\n");
}

async function importPrivate(jwk: Ed25519Jwk): Promise<CryptoKey> {
  assertKey(jwk, true);
  return crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x, d: jwk.d }, { name: "Ed25519" }, false, ["sign"]);
}

async function signText(key: CryptoKey, text: string): Promise<string> {
  return b64(await crypto.subtle.sign({ name: "Ed25519" }, key, enc.encode(text)));
}

// ── Signer ───────────────────────────────────────────────────────────────────────────────────

export interface SignerOptions {
  /** Your private key (a JWK with `d`), or its JSON. */
  key: Ed25519Jwk | string;
  /**
   * Your agent's origin, e.g. "https://bot.example.com". It goes in the `Signature-Agent`
   * header, and verifiers download your keys from `<agent>/.well-known/http-message-signatures-directory`.
   */
  agent: string;
  /** How long a signature stays valid, in seconds. Default: 300. Keep it short. */
  expiresIn?: number;
  /** Extra components to sign, e.g. ["@method", "@path"]. "@authority" and "signature-agent" are always signed. */
  components?: readonly string[];
  /**
   * Shape of the `Signature-Agent` header: "string" (`"https://…"`), or "dictionary"
   * (`sig1="https://…"`, newer drafts). Default: "string". trustbot accepts both.
   */
  agentHeader?: "string" | "dictionary";
  /** Signature label. Default: "sig1". */
  label?: string;
}

export interface Signer {
  /** The id of the signing key. */
  keyid: string;
  /** Your agent origin. */
  agent: string;
  /** A copy of `request` with the three signature headers added. */
  sign(request: Request): Promise<Request>;
  /** The signature headers for a request, to add yourself (axios, got, node:http…). */
  headers(request: { url: string; method?: string; headers?: HeadersInit }): Promise<Record<string, string>>;
  /** fetch, with every request signed. */
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

function originOf(agent: string): string {
  let u: URL;
  try {
    u = new URL(agent);
  } catch {
    throw new TypeError(`agent must be a URL like "https://bot.example.com", not "${agent}"`);
  }
  if (u.protocol !== "https:") throw new TypeError("agent must be an https:// URL: verifiers only download keys over HTTPS");
  return u.origin;
}

/**
 * Creates a signer for your bot or agent.
 *
 * ```js
 * import { createSigner } from "@trustbot/sign";
 *
 * const signer = await createSigner({ key: process.env.BOT_KEY, agent: "https://bot.example.com" });
 * const res = await signer.fetch("https://example.com/page");
 * ```
 */
export async function createSigner(options: SignerOptions): Promise<Signer> {
  const jwk = typeof options.key === "string" ? parseKey(options.key) : options.key;
  const key = await importPrivate(jwk);
  const keyid = await thumbprint(publicKeyOf(jwk));
  const agent = originOf(options.agent);
  const label = options.label ?? "sig1";
  if (!/^[a-z*][a-z0-9_\-.*]*$/.test(label)) throw new TypeError(`label "${label}" isn't a valid key: use lowercase letters and digits`);
  const dictionary = options.agentHeader === "dictionary";
  const agentValue = dictionary ? `${label}=${quote(agent)}` : quote(agent);
  const extra = (options.components ?? []).filter((c) => c !== "@authority" && c !== "signature-agent");
  const components: Component[] = [{ name: "@authority" }, ...extra.map((name) => ({ name })), dictionary ? { name: "signature-agent", key: label } : { name: "signature-agent" }];
  const ttl = options.expiresIn ?? 300;

  async function headersFor(method: string, url: string, base: Headers): Promise<Record<string, string>> {
    base.set("signature-agent", agentValue);
    const now = Math.floor(Date.now() / 1000);
    const params: SignParams = {
      created: now,
      expires: now + ttl,
      nonce: b64(crypto.getRandomValues(new Uint8Array(32))),
      keyid,
      alg: "ed25519",
      tag: "web-bot-auth",
    };
    const text = signatureBase({ method, url, headers: base }, components, params);
    return {
      "signature-agent": agentValue,
      "signature-input": `${label}=${signatureParams(components, params)}`,
      signature: `${label}=:${await signText(key, text)}:`,
    };
  }

  const sign = async (request: Request): Promise<Request> => {
    const headers = new Headers(request.headers);
    const added = await headersFor(request.method, request.url, new Headers(headers));
    for (const [k, v] of Object.entries(added)) headers.set(k, v);
    // duplex is needed by Node when the body is a stream.
    return new Request(request, { headers, ...(request.body ? { duplex: "half" } : {}) } as RequestInit);
  };

  return {
    keyid,
    agent,
    sign,
    headers: (r) => headersFor(r.method ?? "GET", r.url, new Headers(r.headers)),
    fetch: async (input, init) => fetch(await sign(new Request(input, init))),
  };
}

// ── Key directory ────────────────────────────────────────────────────────────────────────────

export interface DirectoryOptions {
  /** Unix time (seconds) from which the keys are valid. */
  nbf?: number;
  /** Unix time (seconds) after which the keys are no longer valid. */
  exp?: number;
}

/**
 * The JSON to serve at `/.well-known/http-message-signatures-directory`: your public keys, each
 * with its `kid`. Pass private keys and only their public halves are published.
 * List both the old and new key while you rotate.
 */
export async function keyDirectory(keys: readonly Ed25519Jwk[], options: DirectoryOptions = {}): Promise<{ keys: Ed25519Jwk[] }> {
  if (!keys.length) throw new TypeError("Pass at least one key");
  return {
    keys: await Promise.all(
      keys.map(async (k) => {
        const pub = publicKeyOf(k);
        const out: Ed25519Jwk = { kty: "OKP", crv: "Ed25519", x: pub.x, kid: await thumbprint(pub) };
        const nbf = k.nbf ?? options.nbf;
        const exp = k.exp ?? options.exp;
        if (nbf !== undefined) out.nbf = nbf;
        if (exp !== undefined) out.exp = exp;
        return out;
      }),
    ),
  };
}

/**
 * A complete response for `/.well-known/http-message-signatures-directory`, signed with each
 * private key you pass (as the directory draft recommends), so verifiers can tell the directory
 * itself is yours.
 *
 * ```js
 * // Next.js: app/.well-known/http-message-signatures-directory/route.ts
 * export const GET = (req) => directoryResponse(req, [parseKey(process.env.BOT_KEY)]);
 * ```
 */
export async function directoryResponse(request: Request, keys: readonly Ed25519Jwk[], options: DirectoryOptions & { maxAge?: number } = {}): Promise<Response> {
  const body = JSON.stringify(await keyDirectory(keys, options));
  const headers = new Headers({ "content-type": DIRECTORY_CONTENT_TYPE, "cache-control": `public, max-age=${options.maxAge ?? 86_400}` });
  const signing = keys.filter((k) => typeof k.d === "string");
  if (signing.length) {
    const now = Math.floor(Date.now() / 1000);
    const components: Component[] = [{ name: "@authority", req: true }];
    const inputs: string[] = [];
    const sigs: string[] = [];
    for (const [i, k] of signing.entries()) {
      const label = `binding${i}`;
      const params: SignParams = { created: now, expires: now + 300, keyid: await thumbprint(publicKeyOf(k)), alg: "ed25519", tag: "http-message-signatures-directory" };
      const text = `"@authority";req: ${new URL(request.url).host.toLowerCase()}\n"@signature-params": ${signatureParams(components, params)}`;
      inputs.push(`${label}=${signatureParams(components, params)}`);
      sigs.push(`${label}=:${await signText(await importPrivate(k), text)}:`);
    }
    headers.set("signature-input", inputs.join(", "));
    headers.set("signature", sigs.join(", "));
  }
  return new Response(body, { status: 200, headers });
}

/** Low-level: sign a signature base with a private key. Returns base64. */
export async function signBase(privateKey: Ed25519Jwk, base: string): Promise<string> {
  return signText(await importPrivate(privateKey), base);
}
