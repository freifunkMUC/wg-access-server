import { act, fireEvent, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';

import { askPassword } from './Present';

afterEach(() => {
  document.body.innerHTML = '';
});

// The password goes to the server as typed, and a dialog that was called off
// must not look like an empty password.
describe('askPassword', () => {
  it('returns the password as typed', async () => {
    let answer: Promise<string | null>;
    act(() => {
      answer = askPassword('Remove the passkey "My phone"?');
    });

    expect(await screen.findByText('Remove the passkey "My phone"?')).toBeTruthy();
    const field = screen.getByLabelText(/^Your password/);
    expect(field.getAttribute('type')).toBe('password');
    fireEvent.change(field, { target: { value: ' the password ' } });
    act(() => {
      fireEvent.click(screen.getByRole('button', { name: 'OK' }));
    });

    expect(await answer!).toBe(' the password ');
  });

  it('returns null when it is called off or left empty', async () => {
    let answer: Promise<string | null>;
    act(() => {
      answer = askPassword('Remove it?');
    });
    await screen.findByText('Remove it?');
    act(() => {
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    });
    expect(await answer!).toBeNull();

    act(() => {
      answer = askPassword('Remove it?');
    });
    await screen.findByText('Remove it?');
    act(() => {
      fireEvent.submit(screen.getByLabelText(/^Your password/).closest('form')!);
    });
    expect(await answer!).toBeNull();
  });
});
