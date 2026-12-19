import React from 'react';
import Link from '@mui/material/Link';
import Typography from '@mui/material/Typography';
import { observer } from 'mobx-react';
import { AppState } from '../AppState';

// Who develops the software, where its source is and which version runs. Fixed
// on purpose: no setting changes or hides it. The sign-in page has the same
// line, in internal/authnz/authtemplates/base.go.html.
export const Footer = observer(function Footer() {
  const version = AppState.info?.buildInfo?.version;
  return (
    <Typography component="footer" variant="body2" color="text.secondary" align="center" sx={{ mt: 'auto', p: 2 }}>
      Developed by{' '}
      <Link href="https://ffmuc.net/" target="_blank" rel="noopener noreferrer">
        freifunkMUC
      </Link>
      {' · '}
      <Link href="https://github.com/freifunkMUC/wg-access-server" target="_blank" rel="noopener noreferrer">
        Source
      </Link>
      {version && ` · ${version}`}
    </Typography>
  );
});
