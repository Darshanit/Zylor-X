import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { canonicalBytes } from "./canonical.js";

export interface KeyFile {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/** keyId = SHA-256 of the raw 32-byte Ed25519 public key. */
export function keyIdFromPublicPem(publicKeyPem: string): string {
  const jwk = createPublicKey(publicKeyPem).export({ format: "jwk" });
  if (!jwk.x) throw new Error("not an Ed25519 public key");
  return sha256Hex(Buffer.from(jwk.x, "base64url"));
}

export function generateKeyFile(): KeyFile {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return { keyId: keyIdFromPublicPem(publicKeyPem), publicKeyPem, privateKeyPem };
}

/**
 * Domain separation: a signature made for one purpose can never validate for another.
 */
function message(purpose: string, payload: unknown): Buffer {
  return Buffer.concat([Buffer.from(`zylorx/v1/${purpose}\n`, "utf8"), canonicalBytes(payload)]);
}

export function signPayload(privateKeyPem: string, purpose: string, payload: unknown): string {
  return sign(null, message(purpose, payload), createPrivateKey(privateKeyPem)).toString("base64url");
}

export function verifyPayload(publicKeyPem: string, purpose: string, payload: unknown, signature: string): boolean {
  try {
    return verify(null, message(purpose, payload), createPublicKey(publicKeyPem), Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}
