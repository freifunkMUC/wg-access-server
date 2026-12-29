import { describe, expect, it, vi } from 'vitest';
import { clientConfig } from './AddDevice';
import { InfoRes } from '../sdk/server_pb';

vi.mock('../Api', () => ({ grpc: {} }));

function serverInfo(overrides: Partial<InfoRes.AsObject> = {}): InfoRes.AsObject {
  return {
    publicKey: 'serverkey=',
    host: { value: 'vpn.example.com' },
    port: 51820,
    allowedIps: '0.0.0.0/0, ::/0',
    dnsEnabled: false,
    dnsAddress: '10.44.0.1, fd48:4c4:7aa9::1',
    clientConfigDnsServers: '',
    clientConfigDnsSearchDomain: '',
    clientConfigMtu: 0,
    clientConfigPersistentKeepalive: 0,
    ...overrides,
  } as InfoRes.AsObject;
}

function config(overrides: Partial<InfoRes.AsObject> = {}, opts: Partial<Parameters<typeof clientConfig>[0]> = {}) {
  return clientConfig({
    info: serverInfo(overrides),
    privateKey: 'devicekey=',
    address: '10.44.0.2/32',
    presharedKey: '',
    persistentKeepalive: 0,
    ...opts,
  });
}

describe('clientConfig', () => {
  it('writes what a client needs to connect', () => {
    const file = config();
    expect(file).toContain('PrivateKey = devicekey=');
    expect(file).toContain('Address = 10.44.0.2/32');
    expect(file).toContain('PublicKey = serverkey=');
    expect(file).toContain('AllowedIPs = 0.0.0.0/0, ::/0');
    expect(file).toContain('Endpoint = vpn.example.com:51820');
  });

  // The whole file, byte for byte: options that are not set leave an empty
  // line, and the file ends without one.
  it('writes the file without any option', () => {
    expect(config()).toBe(
      '[Interface]\nPrivateKey = devicekey=\nAddress = 10.44.0.2/32\n\n\n\n' +
        '[Peer]\nPublicKey = serverkey=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820',
    );
  });

  it('writes the file with every option', () => {
    expect(
      config(
        { dnsEnabled: true, clientConfigDnsSearchDomain: 'vpn.home.arpa', clientConfigMtu: 1280 },
        { presharedKey: 'shared=', persistentKeepalive: 25 },
      ),
    ).toBe(
      '[Interface]\nPrivateKey = devicekey=\nAddress = 10.44.0.2/32\n' +
        'DNS = 10.44.0.1, fd48:4c4:7aa9::1, vpn.home.arpa\nMTU = 1280\n\n' +
        '[Peer]\nPublicKey = serverkey=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\n' +
        'PresharedKey = shared=\nPersistentKeepalive = 25',
    );
  });

  it('keeps the line of an option left out in the middle', () => {
    expect(config({ clientConfigMtu: 1280 }, { persistentKeepalive: 25 })).toBe(
      '[Interface]\nPrivateKey = devicekey=\nAddress = 10.44.0.2/32\n\nMTU = 1280\n\n' +
        '[Peer]\nPublicKey = serverkey=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\n' +
        '\nPersistentKeepalive = 25',
    );
  });

  it('leaves out what is not configured', () => {
    const file = config();
    expect(file).not.toContain('DNS =');
    expect(file).not.toContain('MTU =');
    expect(file).not.toContain('PresharedKey =');
    expect(file).not.toContain('PersistentKeepalive =');
  });

  it('hands out the servers own DNS when it proxies DNS', () => {
    expect(config({ dnsEnabled: true })).toContain('DNS = 10.44.0.1, fd48:4c4:7aa9::1');
  });

  it('prefers the DNS servers the operator configured for clients', () => {
    const file = config({ dnsEnabled: true, clientConfigDnsServers: '9.9.9.9' });
    expect(file).toContain('DNS = 9.9.9.9');
    expect(file).not.toContain('10.44.0.1');
  });

  it('appends the search domain to the DNS line', () => {
    expect(config({ dnsEnabled: true, clientConfigDnsSearchDomain: 'vpn.home.arpa' })).toContain(
      'DNS = 10.44.0.1, fd48:4c4:7aa9::1, vpn.home.arpa',
    );
  });

  it('writes the MTU and the keepalive when they are set', () => {
    expect(config({ clientConfigMtu: 1280 })).toContain('MTU = 1280');
    expect(config({}, { persistentKeepalive: 25 })).toContain('PersistentKeepalive = 25');
  });

  it('writes the pre-shared key only when the device has one', () => {
    expect(config({}, { presharedKey: 'shared=' })).toContain('PresharedKey = shared=');
  });

  it('falls back to the address the browser is on when the server has no external host', () => {
    expect(config({ host: undefined, port: 0 })).toContain(`Endpoint = ${window.location.hostname}:51820`);
  });
});
