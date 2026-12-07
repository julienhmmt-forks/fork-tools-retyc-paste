// Error classes. Every error the library throws on purpose is one of these
// (or a plain Error for programming mistakes such as an invalid server URL).

/** An error response from the server (docs/SPEC.md §4), or a network failure (status 0, code "network"). */
export class ApiError extends Error {
  override name = "ApiError";
  constructor(
    /** HTTP status; 0 for a network error, a 3xx for a refused redirect. */
    public readonly status: number,
    /** Snake_case error code from the server, e.g. "not_found", "rate_limited", "too_large". */
    public readonly code: string,
    message: string,
    /** Seconds to wait before retrying (Retry-After, set on 429); 0 when absent. */
    public readonly retryAfter = 0,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

/** Reports whether err is a 404 from the server (missing, expired or already burnt paste). */
export const isNotFound = (err: unknown): boolean => err instanceof ApiError && err.status === 404;

/** Authentication failed: wrong key, wrong password or tampered ciphertext/flags. */
export class DecryptError extends Error {
  override name = "DecryptError";
  constructor(message = "decryption failed (wrong key or password)") {
    super(message);
  }
}

/** The paste decrypted but its content is malformed (bad v2 header or encoding). */
export class CorruptError extends Error {
  override name = "CorruptError";
  constructor(message = "This paste is corrupt.") {
    super(message);
  }
}

/** The paste is password protected and no password was given. */
export class PasswordRequiredError extends Error {
  override name = "PasswordRequiredError";
  constructor(message = "password required") {
    super(message);
  }
}

/** A share URL points to another server than the client's. */
export class ForeignServerError extends Error {
  override name = "ForeignServerError";
  constructor(
    /** Base URL found in the share URL. */
    public readonly server: string,
    message = `share URL does not point to the configured server (${server})`,
  ) {
    super(message);
  }
}

/** The text is over the server's max_size (UTF-8 bytes): refused before encrypting. */
export class TooLargeError extends Error {
  override name = "TooLargeError";
  constructor(
    /** Size of the text in UTF-8 bytes. */
    public readonly size: number,
    /** The server's max_size in bytes. */
    public readonly limit: number,
  ) {
    super(`paste is too large: ${size} bytes, the server limit is ${limit} bytes`);
  }
}

/** Not a valid share URL (https://host/p/<id>#<key>). */
export class InvalidShareURLError extends Error {
  override name = "InvalidShareURLError";
}
