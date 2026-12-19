import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import Button from '@mui/material/Button';
import { ThemeProvider, getContrastRatio } from '@mui/material/styles';
import { appTheme } from './Theme';

// MUI writes button labels in capitals unless told otherwise. The UI uses
// sentence case everywhere, so a label must show the way it is written.
describe('appTheme', () => {
  for (const dark of [false, true]) {
    it(`keeps the case of button labels (${dark ? 'dark' : 'light'})`, () => {
      render(
        <ThemeProvider theme={appTheme(dark)}>
          <Button>Add a device</Button>
        </ThemeProvider>,
      );
      expect(getComputedStyle(screen.getByRole('button')).textTransform).toBe('none');
    });
  }
});

describe('branding', () => {
  const branding = { primaryColor: '#1b5e20', secondaryColor: '#4e342e', logoUrl: '' };

  it('keeps the default colours without any', () => {
    for (const dark of [false, true]) {
      const theme = appTheme(dark, { primaryColor: '', secondaryColor: '', logoUrl: '/branding/logo' });
      expect(theme.palette.primary).toEqual(appTheme(dark).palette.primary);
      expect(theme.palette.secondary).toEqual(appTheme(dark).palette.secondary);
    }
  });

  it('uses the colours as they are in light mode', () => {
    const { palette } = appTheme(false, branding);
    expect(palette.primary.main).toBe('#1b5e20');
    expect(palette.secondary.main).toBe('#4e342e');
  });

  it('makes dark colours readable in dark mode', () => {
    for (const primaryColor of ['#1b5e20', '#000000', '#0000ff']) {
      const { palette } = appTheme(true, { ...branding, primaryColor });
      expect(getContrastRatio(palette.primary.main, '#383838')).toBeGreaterThanOrEqual(4.5);
      expect(getContrastRatio(palette.secondary.main, '#383838')).toBeGreaterThanOrEqual(4.5);
    }
  });
});
