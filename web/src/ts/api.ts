export interface Config {
  version: string;
  max_size: number;
  expirations: string[];
  default_expiration: string;
  allow_never: boolean;
  allow_server_encryption: boolean;
}

export interface CreateBody {
  /** Crypto format; omitted for v1 (older servers refuse the field). */
  version?: number;
  ciphertext: string;
  iv: string;
  salt: string;
  password: boolean;
  burn_after_reading: boolean;
  expires_in: string;
}

export interface Created {
  id: string;
  url: string;
  delete_token: string;
  expires_at: string | null;
}

export interface PasteDoc {
  id: string;
  version: number;
  ciphertext: string;
  iv: string;
  salt: string;
  password: boolean;
  burn_after_reading: boolean;
  created_at: string;
  expires_at: string | null;
}

export interface PasteMeta {
  id: string;
  version: number;
  password: boolean;
  burn_after_reading: boolean;
  created_at: string;
  expires_at: string | null;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public retryAfter = 0,
  ) {
    super(message);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch("/api/v1" + path, { cache: "no-store", credentials: "omit", ...init });
  } catch {
    throw new ApiError(0, "network", "network error");
  }
  if (!res.ok) {
    const body = (await res.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null;
    throw new ApiError(
      res.status,
      body?.error?.code ?? "error",
      body?.error?.message ?? res.statusText,
      Number(res.headers.get("Retry-After")) || 0,
    );
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export const getConfig = () => call<Config>("/config");
export const getPaste = (id: string) => call<PasteDoc>("/pastes/" + encodeURIComponent(id));
/** Never consumes the paste (unlike getPaste). */
export const getMeta = (id: string) => call<PasteMeta>("/pastes/" + encodeURIComponent(id) + "/meta");
export const createPaste = (body: CreateBody) =>
  call<Created>("/pastes", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
export const deletePaste = (id: string, token: string) =>
  call<void>("/pastes/" + encodeURIComponent(id), { method: "DELETE", headers: { "X-Delete-Token": token } });
