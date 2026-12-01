<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ckgiri/trustbot-sign/main/docs/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/ckgiri/trustbot-sign/main/docs/logo.svg" alt="@trustbot/sign" width="480">
  </picture>
</h1>

<p align="center">
  <a href="https://www.npmjs.com/package/@trustbot/sign"><img src="https://img.shields.io/npm/v/@trustbot/sign" alt="npm version"></a>
  <a href="https://bundlephobia.com/package/@trustbot/sign"><img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies"></a>
  <a href="https://github.com/ckgiri/trustbot-sign/actions/workflows/ci.yml"><img src="https://github.com/ckgiri/trustbot-sign/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ckgiri/trustbot-sign/blob/main/LICENSE"><img src="https://img.shields.io/npm/l/@trustbot/sign" alt="MIT license"></a>
</p>

**Prove your bot is really yours.** Sign your crawler's or AI agent's HTTP requests with [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/), the IETF approach that ChatGPT agent uses, so websites can tell your bot apart from scrapers that copy its name.

<p align="center">
  <img src="https://raw.githubusercontent.com/ckgiri/trustbot-sign/main/docs/code.png" alt="createSigner and signer.fetch signing a request with Web Bot Auth, and npx @trustbot/sign check validating ChatGPT's key directory" width="820">
</p>

```js
import { createSigner } from "@trustbot/sign";

const signer = await createSigner({ key: process.env.BOT_KEY, agent: "https://bot.example.com" });

const res = await signer.fetch("https://example.com/pricing"); // signed
```

- **Signed `fetch` in one line**, or signature headers for axios, got and `node:http`.
- **Key directory** for `/.well-known/http-message-signatures-directory`, itself signed.
- **Standard**: HTTP Message Signatures (RFC 9421) with Ed25519. Reproduces the RFC's own test vector, and is verified end to end by [trustbot](https://github.com/ckgiri/trustbot) in CI.
- **Runs anywhere** with WebCrypto: Node 20+, Deno, Bun, Cloudflare Workers, Vercel Edge.
- **Zero dependencies.**

```bash
npm install @trustbot/sign
```

## Why sign

Your User-Agent is just text: anyone can send `MyBot/1.0`. Sites that get hit by scrapers pretending to be you will block "you", and you can't prove otherwise. IP allowlists break when you move to another cloud.

A signature fixes that. Each request carries an Ed25519 signature over the target host, made with a key only you hold. Sites download your public keys from your own domain and check it. Cloudflare already recognises Web Bot Auth, and sites using [trustbot](https://www.npmjs.com/package/trustbot) can verify your signature in one line.

## Set up in 3 steps

**1. Create a key** and store the private key as a secret, never in code:

```bash
npx @trustbot/sign keygen
# Key id: G9K5g_KfbDuRk3rtts3oa2x-UNoMDjeeBP35pDeJLe8
# Private key: …   ← put this in BOT_KEY
# Public key:  …
```

**2. Publish your public key** at `https://<your-agent-domain>/.well-known/http-message-signatures-directory`.

Next.js (`app/.well-known/http-message-signatures-directory/route.ts`):

```ts
import { directoryResponse, parseKey } from "@trustbot/sign";

export const GET = (req: Request) => directoryResponse(req, [parseKey(process.env.BOT_KEY!)]);
```

Anything else (Express, Workers, a static file): serve the JSON from `npx @trustbot/sign directory` with the content type `application/http-message-signatures-directory+json`. Only the public half of the key is published.

Then check it:

```bash
npx @trustbot/sign check https://bot.example.com
# ✔ https://bot.example.com/.well-known/http-message-signatures-directory
#   1 Ed25519 key: G9K5g_KfbDuRk3rtts3oa2x-UNoMDjeeBP35pDeJLe8
```

**3. Sign your requests:**

```js
import { createSigner } from "@trustbot/sign";

const signer = await createSigner({ key: process.env.BOT_KEY, agent: "https://bot.example.com" });

await signer.fetch("https://example.com/page");                        // signed fetch
const signed = await signer.sign(new Request("https://example.com/")); // sign a Request
const headers = await signer.headers({ url: "https://example.com/" }); // for axios, got, node:http
```

Each request gets three headers:

```http
Signature-Agent: "https://bot.example.com"
Signature-Input: sig1=("@authority" "signature-agent");created=1796175000;expires=1796175300;nonce="…";keyid="G9K5…";alg="ed25519";tag="web-bot-auth"
Signature: sig1=:…:
```

## API

### `createSigner(options) → Promise<Signer>`

| Option | Default | |
|---|---|---|
| `key` | required | Your private key: a JWK object, or its JSON string. |
| `agent` | required | Your agent's https origin. Verifiers fetch your keys from here. |
| `expiresIn` | `300` | Seconds a signature stays valid. Short is safer. |
| `components` | `[]` | Extra parts to sign, e.g. `["@method", "@path"]` to stop a signature being reused on another URL. `@authority` and `signature-agent` are always signed. |
| `agentHeader` | `"string"` | `"dictionary"` for the newer `Signature-Agent: sig1="…"` form. |
| `label` | `"sig1"` | The signature label. |

`Signer` has `sign(request)`, `fetch(input, init)`, `headers({ url, method?, headers? })`, plus `keyid` and `agent`.

### Keys and directory

| | |
|---|---|
| `generateKeyPair()` | `{ privateKey, publicKey, keyid }` |
| `parseKey(json)` | A key from a JSON string, e.g. an environment variable. |
| `keyDirectory(keys, { nbf?, exp? })` | The directory JSON. Pass several keys while you rotate. |
| `directoryResponse(request, keys, { maxAge? })` | A ready `Response`, signed with each private key passed. |
| `thumbprint(jwk)` | A key's id (RFC 7638 thumbprint). |
| `signatureBase()`, `signBase()` | Low-level RFC 9421 building blocks. |

## Rotating keys

1. `npx @trustbot/sign keygen` for a new key.
2. List **both** keys in your directory: `directoryResponse(req, [oldKey, newKey])`.
3. Switch the signer to the new key.
4. After a day (directory caches expire), remove the old key.

## Command line

```bash
npx @trustbot/sign keygen            # new key pair
npx @trustbot/sign directory [key]   # directory JSON for a key (or $BOT_KEY)
npx @trustbot/sign check <origin>    # is the directory served correctly?
```

## Related

- [trustbot](https://www.npmjs.com/package/trustbot): the website's side. Verifies signatures like these, plus official IP ranges and reverse DNS.
- [@trustbot/lists](https://www.npmjs.com/package/@trustbot/lists): known bots and their official IP ranges as data.

## License

MIT © CK Giri
