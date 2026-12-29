import { x25519 } from '@noble/curves/ed25519.js';

// The keys of a device are made here, in the browser: the server is only told
// the public one, and the pre-shared key it has to know as well.
//
// crypto.getRandomValues is available on plain HTTP too, unlike crypto.subtle.
// Without it these functions throw - there is no weaker source to fall back to.

// WireGuard writes its keys as base64 with padding.
function encode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

// clamp makes a private key out of 32 random bytes the way `wg genkey` does.
export function clamp(bytes: Uint8Array): Uint8Array {
  const key = Uint8Array.from(bytes);
  key[0] &= 248;
  key[31] = (key[31] & 127) | 64;
  return key;
}

export function publicKeyOf(privateKey: Uint8Array): Uint8Array {
  return x25519.getPublicKey(privateKey);
}

export function generateKeyPair(): { privateKey: string; publicKey: string } {
  const privateKey = clamp(crypto.getRandomValues(new Uint8Array(32)));
  return { privateKey: encode(privateKey), publicKey: encode(publicKeyOf(privateKey)) };
}

// generatePresharedKey is what `wg genpsk` prints: 32 random bytes, as they are.
export function generatePresharedKey(): string {
  return encode(crypto.getRandomValues(new Uint8Array(32)));
}
