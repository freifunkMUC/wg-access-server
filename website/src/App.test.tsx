import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { App } from './App';
import { grpc } from './Api';
import { AppState } from './AppState';
import { Footer } from './components/Footer';
import { InfoRes } from './sdk/server_pb';

// The footer names the developers and links to the source on every page. It has
// to stay in all states of the app, so these tests render the whole of it.
function expectFooter() {
  const footer = screen.getByRole('contentinfo');
  expect(footer.textContent).toContain('Developed by freifunkMUC');
  expect(screen.getByRole('link', { name: 'freifunkMUC' }).getAttribute('href')).toBe('https://ffmuc.net/');
  expect(screen.getByRole('link', { name: 'Source' }).getAttribute('href')).toBe(
    'https://github.com/freifunkMUC/wg-access-server',
  );
  return footer;
}

describe('App footer', () => {
  beforeEach(() => {
    AppState.info = undefined;
    AppState.loadingError = undefined;
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    AppState.info = undefined;
    AppState.loadingError = undefined;
  });

  it('is there while the server info loads', () => {
    vi.spyOn(grpc.server, 'info').mockReturnValue(new Promise(() => {}));
    render(<App />);
    expectFooter();
  });

  it('is there when the server info cannot be loaded', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(grpc.server, 'info').mockRejectedValue(new Error('unavailable'));
    render(<App />);
    await screen.findByText(/unavailable/);
    expectFooter();
  });

  it('shows the version once the server info has loaded', () => {
    AppState.info = { buildInfo: { version: 'v1.2.3', commit: 'abcdef0' } } as InfoRes.AsObject;
    render(<Footer />);
    expect(expectFooter().textContent).toContain('v1.2.3');
  });
});
