import { createPaste, type Config } from "./api";
import { b64uEncode, encrypt, newKey } from "./crypto";
import { buildShareUrl } from "./pure";
import { fmtBytes } from "./util";

export interface Published {
  id: string;
  url: string;
  token: string;
  expiresAt: string | null;
}

/** Built-in settings used when /api/v1/config cannot be loaded. */
export const DEFAULT_CONFIG: Config = {
  version: "",
  max_size: 131072,
  expirations: ["5m", "1h", "1d", "1w", "1mo"],
  default_expiration: "1d",
  allow_never: false,
  allow_server_encryption: true,
};

const encoder = new TextEncoder();

export const tooLargeMessage = (maxSize: number) => `This paste is too large: the limit is ${fmtBytes(maxSize)}.`;

/** Selectable expirations ("never" appended when allowed) and the default one. */
export function expirationChoices(cfg: Config): { list: string[]; def: string } {
  const list = [...cfg.expirations];
  if (cfg.allow_never && !list.includes("never")) list.push("never");
  return { list, def: list.includes(cfg.default_expiration) ? cfg.default_expiration : (list[0] ?? "1d") };
}

/**
 * Encrypts text in the browser and uploads only the ciphertext (zero-knowledge):
 * the key stays in the returned URL fragment, built from our own origin.
 */
export async function publish(
  origin: string,
  text: string,
  opts: { password?: string; burn?: boolean; expiresIn: string; maxSize: number; title?: string; language?: string },
): Promise<Published> {
  // max_size bounds the ciphertext on the server; holding the text to it too keeps the limit
  // predictable (compression would let some texts through and not others) and readable by every client.
  if (encoder.encode(text).length > opts.maxSize) throw new Error(tooLargeMessage(opts.maxSize));
  const key = newKey();
  const sealed = await encrypt(key, text, { password: opts.password, burn: opts.burn, title: opts.title, language: opts.language });
  if (sealed.ciphertext.length > opts.maxSize) throw new Error(tooLargeMessage(opts.maxSize));
  const res = await createPaste({
    ...(sealed.flags.version === 2 ? { version: 2 } : {}),
    ciphertext: b64uEncode(sealed.ciphertext),
    iv: b64uEncode(sealed.iv),
    salt: b64uEncode(sealed.salt),
    password: sealed.flags.password,
    burn_after_reading: sealed.flags.burn,
    expires_in: opts.expiresIn,
  });
  // Never trust the server-supplied url: build the link from our own origin.
  return { id: res.id, url: buildShareUrl(origin, res.id, b64uEncode(key)), token: res.delete_token, expiresAt: res.expires_at };
}
