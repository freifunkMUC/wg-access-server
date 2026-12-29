import { describe, expect, it, vi } from 'vitest';
import { reloadWhenRestored } from './BackForward';

// a window as far as the function needs one
function fakeWindow() {
  const target = new EventTarget() as EventTarget & { location: { reload: () => void } };
  target.location = { reload: vi.fn() };
  return target;
}

function pageshow(persisted: boolean) {
  return Object.assign(new Event('pageshow'), { persisted });
}

describe('a page restored by Back or Forward', () => {
  it('is loaded again, so that the server decides what it shows', () => {
    const target = fakeWindow();
    reloadWhenRestored(target as unknown as Window);

    target.dispatchEvent(pageshow(true));

    expect(target.location.reload).toHaveBeenCalledTimes(1);
  });

  it('is left alone on an ordinary load', () => {
    const target = fakeWindow();
    reloadWhenRestored(target as unknown as Window);

    target.dispatchEvent(pageshow(false));

    expect(target.location.reload).not.toHaveBeenCalled();
  });
});
