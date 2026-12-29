import { afterEach, describe, expect, it, vi } from 'vitest';
import { clamp, generateKeyPair, generatePresharedKey, publicKeyOf } from './WireGuardKeys';

afterEach(() => vi.unstubAllGlobals());

const fromHex = (hex: string) => Uint8Array.from(hex.match(/../g)!, (byte) => parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const decode = (base64: string) => Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));

// webCryptoPublicKey asks the X25519 of the test's own runtime, which shares
// no code with the one the site uses.
async function webCryptoPublicKey(privateKey: Uint8Array): Promise<string> {
  const pkcs8 = Uint8Array.from([...fromHex('302e020100300506032b656e04220420'), ...privateKey]);
  const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, true, ['deriveBits']);
  const { x } = await crypto.subtle.exportKey('jwk', key);
  return x!.replaceAll('-', '+').replaceAll('_', '/') + '=';
}

describe('publicKeyOf', () => {
  it.each([
    // RFC 7748, section 6.1: Alice and Bob
    [
      '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
      '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
    ],
    [
      '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
      'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
    ],
    // RFC 7748, section 5.2: the first iteration, whose u is the base point
    [
      '0900000000000000000000000000000000000000000000000000000000000000',
      '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079',
    ],
  ])('gives the public key of the RFC 7748 vector %s', (scalar, expected) => {
    expect(toHex(publicKeyOf(fromHex(scalar)))).toBe(expected);
    // clamping a key first, as generateKeyPair does, changes nothing about it
    expect(toHex(publicKeyOf(clamp(fromHex(scalar))))).toBe(expected);
  });
});

describe('clamp', () => {
  it('clears and sets the bits wg genkey does and leaves the others alone', () => {
    const ones = 'ff'.repeat(30);
    const zeros = '00'.repeat(30);
    expect(toHex(clamp(new Uint8Array(32).fill(0xff)))).toBe('f8' + ones + '7f');
    expect(toHex(clamp(new Uint8Array(32)))).toBe('00' + zeros + '40');
  });
});

describe('generateKeyPair', () => {
  it('gives clamped keys with the public key WebCrypto derives, 1000 times', async () => {
    const seen = new Set<string>();
    for (let i = 0; i < 1000; i++) {
      const { privateKey, publicKey } = generateKeyPair();
      expect(privateKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
      expect(publicKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);

      const bytes = decode(privateKey);
      expect(bytes).toEqual(clamp(bytes));
      expect(publicKey).toBe(await webCryptoPublicKey(bytes));
      seen.add(privateKey);
    }
    expect(seen.size).toBe(1000);
  }, 60_000);

  // crypto.subtle does not exist on a page served over plain HTTP
  it('works without crypto.subtle', () => {
    const { getRandomValues } = crypto;
    vi.stubGlobal('crypto', { getRandomValues: getRandomValues.bind(crypto) });
    expect(generateKeyPair().publicKey).toHaveLength(44);
    expect(generatePresharedKey()).toHaveLength(44);
  });

  it('throws rather than use a weaker source of randomness', () => {
    vi.stubGlobal('crypto', undefined);
    expect(() => generateKeyPair()).toThrow();
    expect(() => generatePresharedKey()).toThrow();
  });
});

describe('generatePresharedKey', () => {
  it('writes the random bytes as they are', () => {
    vi.stubGlobal('crypto', { getRandomValues: (bytes: Uint8Array) => bytes.fill(0xff) });
    expect(toHex(decode(generatePresharedKey()))).toBe('ff'.repeat(32));
  });
});
