#!/usr/bin/env node
import { DIRECTORY_PATH, generateKeyPair, keyDirectory, parseKey, thumbprint, version } from "./index.js";

const HELP = `@trustbot/sign ${version}: sign your bot's requests (Web Bot Auth)

Usage
  trustbot-sign keygen               Create a key pair. Keep the private key secret.
  trustbot-sign directory [key-json] Print the key directory JSON for a key
                                     (or the BOT_KEY environment variable)
  trustbot-sign check <origin>       Check that <origin>${DIRECTORY_PATH}
                                     is served correctly

Examples
  npx @trustbot/sign keygen
  BOT_KEY='{"kty":"OKP",...}' npx @trustbot/sign directory
  npx @trustbot/sign check https://bot.example.com
`;

const [command, arg] = process.argv.slice(2);

async function main(): Promise<number> {
  if (command === "keygen") {
    const { privateKey, publicKey, keyid } = await generateKeyPair();
    console.log(`Key id: ${keyid}

Private key: store it as a secret, e.g. the BOT_KEY environment variable. Never commit it.
${JSON.stringify(privateKey)}

Public key: goes in your key directory (trustbot-sign directory prints it).
${JSON.stringify(publicKey)}`);
    return 0;
  }
  if (command === "directory") {
    const raw = arg ?? process.env.BOT_KEY;
    if (!raw) {
      console.error("Pass a key as JSON, or set BOT_KEY.");
      return 2;
    }
    console.log(JSON.stringify(await keyDirectory([parseKey(raw)]), null, 2));
    return 0;
  }
  if (command === "check") {
    if (!arg) {
      console.error("Pass your agent's origin, e.g. https://bot.example.com");
      return 2;
    }
    const url = new URL(DIRECTORY_PATH, arg).href;
    const problems: string[] = [];
    let res: Response;
    try {
      res = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(15_000) });
    } catch (error) {
      console.error(`✘ Couldn't fetch ${url}: ${(error as Error).message}`);
      return 1;
    }
    if (!url.startsWith("https://")) problems.push("the origin must use https://");
    if (res.status !== 200) problems.push(`answered HTTP ${res.status}, not 200 (redirects aren't followed by verifiers)`);
    const type = res.headers.get("content-type") ?? "";
    if (!type.includes("http-message-signatures-directory+json") && !type.includes("json")) problems.push(`content-type is "${type}", expected application/http-message-signatures-directory+json`);
    let keys: { kty?: string; crv?: string; x?: string; kid?: string; exp?: number }[] = [];
    try {
      keys = (JSON.parse(await res.text()) as { keys?: typeof keys }).keys ?? [];
    } catch {
      problems.push("the body isn't JSON");
    }
    const usable = [];
    for (const k of keys) {
      if (k.kty !== "OKP" || k.crv !== "Ed25519" || !k.x) continue;
      const kid = await thumbprint({ kty: "OKP", crv: "Ed25519", x: k.x });
      if (k.kid && k.kid !== kid) problems.push(`key ${k.kid} has the wrong kid: its thumbprint is ${kid}`);
      if (k.exp && k.exp * 1000 < Date.now()) problems.push(`key ${kid} expired on ${new Date(k.exp * 1000).toISOString().slice(0, 10)}`);
      usable.push(kid);
    }
    if (!usable.length) problems.push("no Ed25519 keys in it");
    if (problems.length) {
      console.log(`✘ ${url}\n${problems.map((p) => `  - ${p}`).join("\n")}`);
      return 1;
    }
    console.log(`✔ ${url}\n  ${usable.length} Ed25519 key${usable.length > 1 ? "s" : ""}: ${usable.join(", ")}`);
    return 0;
  }
  if (command === "-v" || command === "--version") {
    console.log(version);
    return 0;
  }
  console.log(HELP);
  return command && command !== "-h" && command !== "--help" ? 2 : 0;
}

main().then(
  (code) => (process.exitCode = code),
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 2;
  },
);
