import { act, cleanup, render, screen } from '@testing-library/react';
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

vi.mock('../Api', () => ({
  grpc: { devices: { listDevices: vi.fn() } },
}));
// the list and what goes on in the form are not what is tested here
vi.mock('./DeviceListItem', () => ({
  DeviceListItem: ({ device }: { device: { name: string } }) => <div>{device.name}</div>,
  DeviceListItemSkeleton: () => <div>loading</div>,
}));
vi.mock('./AddDevice', () => ({
  AddDevice: () => <div>the form, with a dialog that may be open</div>,
}));

import { grpc } from '../Api';
import { AppState } from '../AppState';
import { Devices } from './Devices';

const listDevices = vi.mocked(grpc.devices.listDevices, { partial: true });
const phone = { name: 'phone' } as Awaited<ReturnType<typeof grpc.devices.listDevices>>['items'][number];

// lets the refresh that is due after `seconds` run
async function later(seconds: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(seconds * 1000);
  });
}

describe('the device list, refreshed every 30 seconds', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    AppState.clearLoadingError();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  // One refresh that failed used to replace the whole page with an error for
  // good: the list stopped refreshing, and an open dialog was gone.
  it('keeps the page and goes on refreshing after a refresh that failed', async () => {
    listDevices
      .mockResolvedValueOnce({ items: [phone] })
      .mockRejectedValueOnce(new Error('rpc unavailable'))
      .mockResolvedValue({ items: [phone, { ...phone, name: 'laptop' }] });

    render(<Devices />);
    await later(0);
    expect(screen.getByText('phone')).toBeTruthy();

    await later(30);
    // the list and the form are still there, with a note about the failure
    expect(screen.getByText('phone')).toBeTruthy();
    expect(screen.getByText(/the form/)).toBeTruthy();
    expect(screen.getByText(/could not be refreshed.*rpc unavailable/)).toBeTruthy();
    expect(screen.queryByText('Error loading the page')).toBeNull();
    // and nothing else of the application is replaced by an error
    expect(AppState.loadingError).toBeUndefined();

    await later(30);
    expect(listDevices).toHaveBeenCalledTimes(3);
    expect(screen.getByText('laptop')).toBeTruthy();
    expect(screen.queryByText(/could not be refreshed/)).toBeNull();
  });

  it('shows the error while nothing could be loaded yet, and recovers', async () => {
    listDevices.mockRejectedValueOnce(new Error('rpc unavailable')).mockResolvedValue({ items: [phone] });

    render(<Devices />);
    await later(0);
    expect(screen.getByText('Error loading the page')).toBeTruthy();
    expect(screen.getByText('rpc unavailable')).toBeTruthy();

    await later(30);
    expect(screen.getByText('phone')).toBeTruthy();
    expect(screen.queryByText('Error loading the page')).toBeNull();
  });
});
