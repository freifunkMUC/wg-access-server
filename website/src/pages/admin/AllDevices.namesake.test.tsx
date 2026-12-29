import { cleanup, fireEvent, render, waitFor, within } from '@testing-library/react';
import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// AppState reads window.matchMedia at module load time; jsdom does not
// implement it, so stub it before any imports are evaluated.
vi.hoisted(() => {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
});

vi.mock('../../Api', () => ({
  grpc: {
    server: { info: vi.fn() },
    users: { listUsers: vi.fn(), deleteUser: vi.fn() },
    devices: {
      listAllDevices: vi.fn(),
      listDevices: vi.fn(),
      addDevice: vi.fn(),
      deleteDevice: vi.fn(),
      setDeviceAccess: vi.fn(),
      setDeviceRoutes: vi.fn(),
    },
  },
  toDate: (t: { seconds: number }) => new Date(t.seconds * 1000),
  dateToTimestamp: (d: Date) => ({ seconds: Math.round(d.getTime() / 1000), nanos: 0 }),
}));

vi.mock('../../components/Present', () => ({ confirm: vi.fn(), present: vi.fn() }));
vi.mock('../../components/Toast', () => ({ toast: vi.fn() }));

import { grpc } from '../../Api';
import { AppState } from '../../AppState';
import { Device } from '../../sdk/devices_pb';
import { User } from '../../sdk/users_pb';
import { confirm } from '../../components/Present';
import { AllDevices, whoIs } from './AllDevices';

const listUsers = vi.mocked(grpc.users.listUsers);
const listAllDevices = vi.mocked(grpc.devices.listAllDevices);

function makeDevice(overrides: Partial<Device.AsObject> = {}): Device.AsObject {
  return {
    name: 'device',
    owner: 'alice',
    ownerName: 'Alice Example',
    ownerEmail: 'alice@example.com',
    ownerProvider: 'basic',
    publicKey: 'pubkey',
    presharedKey: '',
    address: '10.44.0.2/32',
    endpoint: '',
    connected: false,
    receiveBytes: 0,
    transmitBytes: 0,
    disabled: false,
    routes: [],
    ...overrides,
  } as Device.AsObject;
}

function makeUser(overrides: Partial<User.AsObject> = {}): User.AsObject {
  return { name: 'alice', displayName: 'Alice Example', policies: [], ...overrides } as User.AsObject;
}

// The display name comes from the identity provider, where anybody may carry
// anybody's. Two accounts with the same display name and a device of the same
// name must still be two different rows for the admin, and a question before
// something is deleted or taken away must say which account it is about.
describe('accounts with the same display name', () => {
  beforeEach(() => AppState.setInfo({ isAdmin: true, subject: 'admin' } as never));
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  const namesake = (owner: string) =>
    makeDevice({ owner, ownerName: 'Alice Example', ownerEmail: '', ownerProvider: 'oidc', name: 'office-router' });

  async function renderNamesakes() {
    listAllDevices.mockResolvedValue({ items: [namesake('sub-alice'), namesake('sub-mallory')] } as never);
    listUsers.mockResolvedValue({
      items: [makeUser({ name: 'sub-alice' }), makeUser({ name: 'sub-mallory' })],
    } as never);
    const view = render(<AllDevices />);
    await waitFor(() => expect(view.container.querySelectorAll('tbody tr').length).toBe(4));
    return view;
  }

  it('shows the account in every row', async () => {
    const { container } = await renderNamesakes();
    const rows = [...container.querySelectorAll('tbody tr')].map((row) => row.textContent ?? '');

    expect(rows[0]).not.toBe(rows[1]);
    expect(rows[2]).not.toBe(rows[3]);
    for (const account of ['sub-alice', 'sub-mallory']) {
      expect(rows.filter((row) => row.includes(account))).toHaveLength(2);
    }
  });

  it('names the account before deleting a device', async () => {
    vi.mocked(confirm).mockResolvedValue(false);
    const { container } = await renderNamesakes();

    const row = [...container.querySelectorAll('tbody tr')].find((r) => r.textContent?.includes('sub-mallory'));
    fireEvent.click(within(row as HTMLElement).getByRole('button', { name: /delete/i }));

    await waitFor(() => expect(confirm).toHaveBeenCalled());
    expect(vi.mocked(confirm).mock.calls[0][0]).toContain('Alice Example (sub-mallory)');
    expect(grpc.devices.deleteDevice).not.toHaveBeenCalled();
  });

  it('does not repeat a name that is the account', () => {
    expect(whoIs('Alice Example', 'sub-alice')).toBe('Alice Example (sub-alice)');
    expect(whoIs('', 'alice')).toBe('alice');
    expect(whoIs(undefined, 'alice')).toBe('alice');
    expect(whoIs('alice', 'alice')).toBe('alice');
  });
});
