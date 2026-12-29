import React, { useState } from 'react';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Chip from '@mui/material/Chip';
import Stack from '@mui/material/Stack';
import TextField from '@mui/material/TextField';
import Typography from '@mui/material/Typography';
import { observer } from 'mobx-react';
import { grpc } from '../Api';
import { AppState } from '../AppState';
import { QRCode } from '../components/QRCode';
import { toast } from '../components/Toast';
import { errorMessage } from '../Util';

// how few recovery codes are worth pointing out
export const fewRecoveryCodes = 3;

// TwoFactor is the second factor of the built-in sign-in: setting it up,
// turning it off, and the recovery codes that are shown exactly once.
export const TwoFactor = observer(function TwoFactor() {
  // the enrolment in progress, if any
  const [setup, setSetup] = useState<{ secret: string; uri: string }>();
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  // asked for to finish the setup, as when turning it off
  const [enrolPassword, setEnrolPassword] = useState('');
  // a field of its own, so that the password typed to get new codes cannot
  // end up submitted by the button that turns the second factor off
  const [codesPassword, setCodesPassword] = useState('');
  const [recovery, setRecovery] = useState<string[]>();
  const [error, setError] = useState<string>();
  const [working, setWorking] = useState(false);

  // The authenticator app, which is what this section sets up and turns off.
  // twoFactorEnabled is also set by a passkey alone, with no app to show.
  const enabled = !!AppState.info?.authenticatorAppEnabled;
  const passkeys = AppState.info?.passkeys ?? 0;
  const left = AppState.info?.recoveryCodesLeft ?? 0;

  const refreshInfo = async () => {
    try {
      AppState.setInfo(await grpc.server.info({}));
    } catch (e) {
      console.error('Failed to reload the server info:', e);
    }
  };

  const start = async () => {
    setError(undefined);
    setWorking(true);
    try {
      const res = await grpc.users.startTwoFactor({});
      setSetup({ secret: res.secret, uri: res.uri });
      setCode('');
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setWorking(false);
    }
  };

  const confirm = async (event: React.SubmitEvent) => {
    event.preventDefault();
    setError(undefined);
    setWorking(true);
    try {
      const res = await grpc.users.confirmTwoFactor({ code, password: enrolPassword });
      setRecovery(res.recoveryCodes);
      setSetup(undefined);
      setCode('');
      setEnrolPassword('');
      toast({ text: 'Two-factor authentication is on', intent: 'success' });
      await refreshInfo();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setWorking(false);
    }
  };

  // A fresh set, without turning the second factor off and on again: the
  // authenticator app stays as it is, only the codes change.
  const newCodes = async (event: React.SubmitEvent) => {
    event.preventDefault();
    setError(undefined);
    setWorking(true);
    try {
      const res = await grpc.users.newRecoveryCodes({ password: codesPassword });
      setRecovery(res.recoveryCodes);
      setCodesPassword('');
      toast({ text: 'New recovery codes', intent: 'success' });
      await refreshInfo();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setWorking(false);
    }
  };

  const disable = async (event: React.SubmitEvent) => {
    event.preventDefault();
    setError(undefined);
    setWorking(true);
    try {
      await grpc.users.disableTwoFactor({ password });
      setPassword('');
      setRecovery(undefined);
      toast({ text: 'Two-factor authentication is off', intent: 'success' });
      await refreshInfo();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setWorking(false);
    }
  };

  if (!AppState.info?.passwordChangeEnabled) {
    return null;
  }

  return (
    <Box sx={{ mt: 5 }}>
      <Typography variant="h5" sx={{ mb: 2 }}>
        Two-factor authentication
        {enabled && <Chip label="On" color="success" size="small" sx={{ ml: 1 }} />}
      </Typography>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}

      {recovery && (
        <Alert severity="warning" sx={{ mb: 2 }} data-testid="recovery-codes">
          <Typography sx={{ mb: 1 }}>
            Write these recovery codes down and keep them somewhere safe. Each signs you in once, and this is the only
            time they are shown - the server keeps only their hashes.
          </Typography>
          <Box component="pre" sx={{ m: 0, fontFamily: 'monospace' }}>
            {recovery.join('\n')}
          </Box>
        </Alert>
      )}

      {!enabled && !setup && (
        <>
          <Typography variant="body2" sx={{ mb: 2 }}>
            Ask for a code from an authenticator app on top of your password. Somebody who learns your password then
            still cannot sign in as you.
          </Typography>
          <Button variant="contained" disabled={working} onClick={start}>
            Set up two-factor
          </Button>
        </>
      )}

      {setup && (
        <form onSubmit={confirm}>
          <Typography variant="body2" sx={{ mb: 2 }}>
            Scan this with your authenticator app, then type the code it shows and your password to finish. Nothing is
            asked of you until you do. Finishing signs out every other browser you are signed in with and revokes your
            API tokens.
          </Typography>
          <QRCode content={setup.uri} />
          <Typography variant="body2" sx={{ mt: 2 }}>
            Cannot scan it? Enter this secret by hand:
          </Typography>
          <Box component="code" data-testid="totp-secret" sx={{ wordBreak: 'break-all' }}>
            {setup.secret}
          </Box>
          <Stack direction="row" spacing={1} sx={{ mt: 2, alignItems: 'flex-start' }}>
            <TextField
              required
              label="Code from the app"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              slotProps={{ htmlInput: { inputMode: 'numeric', autoComplete: 'one-time-code', maxLength: 6 } }}
            />
            <TextField
              required
              type="password"
              label="Your password"
              autoComplete="current-password"
              value={enrolPassword}
              onChange={(e) => setEnrolPassword(e.target.value)}
            />
            <Button
              type="submit"
              variant="contained"
              disabled={working || code.length < 6 || !enrolPassword}
              sx={{ mt: 1 }}
            >
              Turn it on
            </Button>
            <Button
              disabled={working}
              onClick={() => {
                setSetup(undefined);
                setEnrolPassword('');
              }}
              sx={{ mt: 1 }}
            >
              Cancel
            </Button>
          </Stack>
        </form>
      )}

      {enabled && (
        <>
          <Typography variant="body2" sx={{ mb: 2 }}>
            You are asked for a code from your authenticator app when you sign in.
          </Typography>

          <Typography variant="subtitle2" sx={{ mb: 1 }}>
            Recovery codes
          </Typography>
          <Typography variant="body2" sx={{ mb: 2 }}>
            {left > 0 ? `${left} recovery code${left === 1 ? '' : 's'} left.` : 'No recovery codes left.'}
            {left <= fewRecoveryCodes && ' A fresh set of ten replaces them; the old ones stop working at once.'} Your
            authenticator app is not touched, so there is nothing to scan again.
          </Typography>
          <form onSubmit={newCodes}>
            <Stack direction="row" spacing={1} sx={{ mb: 3, alignItems: 'flex-start' }}>
              <TextField
                required
                type="password"
                label="Password"
                autoComplete="current-password"
                value={codesPassword}
                onChange={(e) => setCodesPassword(e.target.value)}
                helperText="Asked for, so that a browser you left signed in cannot hand out new codes"
              />
              <Button type="submit" variant="outlined" disabled={working} sx={{ mt: 1 }}>
                New recovery codes
              </Button>
            </Stack>
          </form>

          <form onSubmit={disable}>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
              <TextField
                required
                type="password"
                label="Your password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                helperText={
                  'Asked for, so that a browser you left signed in cannot turn it off.' +
                  (passkeys > 0 ? ' Your passkeys stay and are still asked for when you sign in.' : '')
                }
              />
              <Button type="submit" variant="outlined" color="error" disabled={working} sx={{ mt: 1 }}>
                Turn it off
              </Button>
            </Stack>
          </form>
        </>
      )}
    </Box>
  );
});
