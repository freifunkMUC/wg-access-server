import { createTheme, getContrastRatio, lighten } from '@mui/material/styles';
import { Branding } from './sdk/server_pb';

// The lightest background of MUI's dark mode, the one of a dialog, and the
// contrast WCAG wants for text
const darkBackground = '#383838';
const textContrast = 4.5;

// The configured colours are one pair for both modes. On the dark background
// a colour made for a white one is made lighter until text in it is readable.
export function forMode(color: string, dark: boolean) {
  let shade = color;
  for (let step = 1; dark && step <= 20 && getContrastRatio(shade, darkBackground) < textContrast; step++) {
    shade = lighten(color, step / 20);
  }
  return shade;
}

// One theme for the app and for the dialogs rendered outside of it.
// Buttons and tabs keep the case their label is written in: the UI uses
// sentence case throughout ("Add a device", "Sign in"), like the sign-in page.
export function appTheme(dark: boolean, branding?: Omit<Branding, '$typeName'>) {
  return createTheme({
    palette: {
      mode: dark ? 'dark' : 'light',
      ...(branding?.primaryColor && {
        primary: { main: forMode(branding.primaryColor, dark) },
        secondary: { main: forMode(branding.secondaryColor, dark) },
      }),
    },
    components: {
      MuiButton: { styleOverrides: { root: { textTransform: 'none' } } },
      MuiTab: { styleOverrides: { root: { textTransform: 'none' } } },
    },
  });
}
