import Button from '@mui/material/Button';
import Checkbox from '@mui/material/Checkbox';
import Chip from '@mui/material/Chip';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogContentText from '@mui/material/DialogContentText';
import DialogTitle from '@mui/material/DialogTitle';
import InputAdornment from '@mui/material/InputAdornment';
import MenuItem from '@mui/material/MenuItem';
import Stack from '@mui/material/Stack';
import TablePagination from '@mui/material/TablePagination';
import TextField from '@mui/material/TextField';
import Table from '@mui/material/Table';
import TableBody from '@mui/material/TableBody';
import TableCell from '@mui/material/TableCell';
import TableContainer from '@mui/material/TableContainer';
import TableHead from '@mui/material/TableHead';
import TableRow from '@mui/material/TableRow';
import TableSortLabel from '@mui/material/TableSortLabel';
import Typography from '@mui/material/Typography';
import SearchIcon from '@mui/icons-material/Search';
import WifiIcon from '@mui/icons-material/Wifi';
import WifiOffIcon from '@mui/icons-material/WifiOff';
import Avatar from '@mui/material/Avatar';
import { observer } from 'mobx-react';
import React from 'react';
import { dateToTimestamp, grpc, toDate } from '../../Api';
import { AppState } from '../../AppState';
import { confirm } from '../../components/Present';
import { toast } from '../../components/Toast';
import { Device, SetDeviceAccessReq } from '../../sdk/devices_pb';
import { User } from '../../sdk/users_pb';
import { accessRank, deviceAccess, errorMessage, lastSeen } from '../../Util';
import { useLoaded } from '../../hooks';
import numeral from 'numeral';
import { Loading } from '../../components/Loading';
import { Error } from '../../components/Error';

// count writes "1 device" and "2 devices", so that what an action reports
// back reads like a sentence.
export function count(n: number, thing: string): string {
  return `${n} ${thing}${n === 1 ? '' : 's'}`;
}

// deviceKey names a device across the table: the name alone is not unique,
// two users may both have a "laptop".
// whoIs names somebody for an admin who is about to act on them. The display
// name comes from the identity provider and anybody there may carry
// anybody's; the account name is what the server acts on, so it is always
// part of the answer.
export function whoIs(displayName: string | undefined, account: string): string {
  return displayName && displayName !== account ? `${displayName} (${account})` : account;
}

export function deviceKey(device: Pick<Device.AsObject, 'owner' | 'name'>): string {
  return `${device.owner}/${device.name}`;
}

// runAll applies an action to many devices, a few at a time, and reports how
// many worked. Sequentially it would be one round trip per device - three
// hundred of them is a minute of waiting - and all at once it would be three
// hundred requests in flight, which is a way to knock over the server an admin
// is trying to tidy up.
export async function runAll<T>(
  items: T[],
  action: (item: T) => Promise<unknown>,
  concurrency = 5,
): Promise<{ done: number; failed: number }> {
  let done = 0;
  let failed = 0;
  let next = 0;

  const worker = async () => {
    for (let i = next++; i < items.length; i = next++) {
      try {
        await action(items[i]);
        done++;
      } catch (error) {
        console.error('Bulk action failed for one device:', error);
        failed++;
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  return { done, failed };
}

type SortColumn = keyof Device.AsObject | 'download' | 'upload' | 'connected' | 'access';

export const AllDevices = observer(function AllDevices() {
  const [sortBy, setSortBy] = React.useState<SortColumn>('lastHandshakeTime');
  const [sortOrder, setSortOrder] = React.useState<'asc' | 'desc'>('desc');
  // what the device table shows of what was loaded
  const [deviceQuery, setDeviceQuery] = React.useState('');
  const [deviceState, setDeviceState] = React.useState<DeviceState>('all');
  const [devicePage, setDevicePage] = React.useState(0);
  const [devicesPerPage, setDevicesPerPage] = React.useState(25);
  // ... and of the users
  const [userQuery, setUserQuery] = React.useState('');
  const [userPage, setUserPage] = React.useState(0);
  const [usersPerPage, setUsersPerPage] = React.useState(25);
  // the device whose expiry date is being changed, if any
  const [expiryDevice, setExpiryDevice] = React.useState<Device.AsObject>();
  // ... and the one whose networks are being changed
  const [routesDevice, setRoutesDevice] = React.useState<Device.AsObject>();
  // the devices ticked for an action on all of them at once, by deviceKey
  const [selected, setSelected] = React.useState<ReadonlySet<string>>(new Set());
  // whether one of those actions is running, so it cannot be started twice
  const [working, setWorking] = React.useState(false);

  const userResource = useLoaded(async () => {
    try {
      const result = await grpc.users.listUsers({});
      AppState.clearLoadingError();
      return result.items;
    } catch (error) {
      console.error('An error occurred:', error);
      AppState.setLoadingError(errorMessage(error));
      return null;
    }
  });

  const deviceResource = useLoaded(async () => {
    try {
      const res = await grpc.devices.listAllDevices({});
      AppState.clearLoadingError();
      return res.items;
    } catch (error) {
      console.error('An error occurred:', error);
      AppState.setLoadingError(errorMessage(error));
      return null;
    }
  });

  const requestSort = (column: SortColumn) => {
    const isAsc = sortBy === column && sortOrder === 'asc';
    setSortOrder(isAsc ? 'desc' : 'asc');
    setSortBy(column);
  };

  const matchingDevices = sortDevices(
    filterDevices(deviceResource.current, deviceQuery, deviceState),
    sortBy,
    sortOrder,
  );

  // a search that leaves fewer rows than the page we are on would show an
  // empty table, so every change of what is looked for starts at the front.
  // What was ticked goes with it: acting on devices the table no longer shows
  // is the kind of surprise a bulk action must not hold.
  React.useEffect(() => {
    setDevicePage(0);
    setSelected(new Set());
  }, [deviceQuery, deviceState]);
  React.useEffect(() => setUserPage(0), [userQuery]);

  // Deleting a user is more than their devices: the server forgets them, and
  // with that a revocation. The question says so - an admin tidying up
  // somebody they revoked would otherwise let them back in.
  const deleteUser = async (user: User.AsObject) => {
    const whom = whoIs(user.displayName, user.name);
    const question =
      `Delete ${whom}? Their devices are deleted, they are signed out everywhere and their API tokens are revoked. ` +
      'The server also forgets what it keeps about them: a password they set themselves, their authenticator app ' +
      'and their passkeys.' +
      (user.accessRevoked
        ? ` The revocation of their access is forgotten with it: ${whom} can sign in again for as long as the ` +
          'configuration or the identity provider lets them. To keep them out, leave them here.'
        : '');
    if (await confirm(question)) {
      try {
        await grpc.users.deleteUser({
          name: user.name,
        });
        await userResource.refresh();
        await deviceResource.refresh();
      } catch (error) {
        console.error('Failed to delete user:', error);
        toast({ text: 'Failed to delete the user: ' + errorMessage(error), intent: 'error' });
      }
    }
  };

  // revokeAccess takes every way in from somebody at once, without deleting
  // anything: their devices keep their keys and addresses, so lifting the
  // blocks gives the access back without them setting up a client anew. It
  // also keeps them from signing in until a block is lifted again.
  const revokeAccess = async (user: User.AsObject) => {
    const whom = user.displayName || user.name;
    if (
      !(await confirm(
        `Take ${whoIs(user.displayName, user.name)}'s access away? Their devices stop connecting, their API tokens are revoked and ` +
          'they are signed out everywhere, and they cannot sign in again. Nothing is deleted - ' +
          'unblocking one of their devices gives the access back.',
      ))
    ) {
      return;
    }
    try {
      const res = await grpc.users.revokeAccess({ name: user.name });
      toast({
        text: `${whom}: ${count(res.devicesBlocked, 'device')} blocked, ${count(
          res.tokensDeleted,
          'API token',
        )} revoked, ${count(res.sessionsEnded, 'session')} ended`,
        intent: 'success',
      });
      await userResource.refresh();
      await deviceResource.refresh();
    } catch (error) {
      console.error('Failed to revoke access:', error);
      toast({ text: 'Failed to take the access away: ' + errorMessage(error), intent: 'error' });
    }
  };

  // resetTwoFactor takes somebody's second factor away, for an admin helping
  // a person whose phone is gone. Their password alone then signs them in, so
  // it is as much trust as handing out a password - and the question says so.
  const resetTwoFactor = async (user: User.AsObject) => {
    const whom = user.displayName || user.name;
    if (
      !(await confirm(
        `Remove the second factor of ${whoIs(user.displayName, user.name)}? Their password alone then signs them in, so only do this once you ` +
          'know who you are talking to.',
      ))
    ) {
      return;
    }
    try {
      await grpc.users.resetTwoFactor({ name: user.name });
      toast({ text: `${whom} can sign in with their password again`, intent: 'success' });
      await userResource.refresh();
    } catch (error) {
      console.error('Failed to reset the second factor:', error);
      toast({ text: 'Failed to remove the second factor: ' + errorMessage(error), intent: 'error' });
    }
  };

  // setAccess sends one change - blocking a device, or its expiry date - and
  // leaves the other as it is, so two admins working at the same time do not
  // undo each other.
  const setAccess = async (device: Device.AsObject, change: Partial<SetDeviceAccessReq.AsObject>, done: string) => {
    try {
      await grpc.devices.setDeviceAccess({
        name: device.name,
        owner: { value: device.owner },
        clearExpiresAt: false,
        ...change,
      });
      toast({ text: done, intent: 'success' });
      // lifting a block can also lift the user's revocation
      await userResource.refresh();
      await deviceResource.refresh();
    } catch (error) {
      console.error('Failed to change the access of the device:', error);
      toast({ text: 'Failed to change the access of the device: ' + errorMessage(error), intent: 'error' });
    }
  };

  // Lifting the block of one device is what gives somebody whose access was
  // revoked their access back, sign-in included. Those are named, so that it
  // does not happen by the way.
  const revokedOwners = (devices: Device.AsObject[]) => {
    const revoked = new Set((userResource.current ?? []).filter((user) => user.accessRevoked).map((user) => user.name));
    const owners = new Map<string, string>();
    for (const device of devices) {
      if (revoked.has(device.owner)) {
        owners.set(device.owner, whoIs(device.ownerName, device.owner));
      }
    }
    return [...owners.values()];
  };

  const toggleBlocked = async (device: Device.AsObject) => {
    const blocked = !device.disabled;
    const [revoked] = blocked ? [] : revokedOwners([device]);
    if (
      revoked &&
      !(await confirm(
        `Let ${device.name} connect again? The access of ${revoked} was taken away, and unblocking one of their ` +
          'devices gives it back: they can sign in again.',
      ))
    ) {
      return;
    }
    return setAccess(
      device,
      { disabled: { value: blocked } },
      blocked
        ? `${device.name} is blocked and cannot connect any more`
        : `${device.name} may connect again - the configuration the user has keeps working`,
    );
  };

  const setRoutes = async (device: Device.AsObject, routes: string[]) => {
    try {
      await grpc.devices.setDeviceRoutes({ name: device.name, owner: { value: device.owner }, routes });
      toast({
        text: routes.length
          ? `${device.name} now carries the traffic for ${routes.join(', ')}`
          : `${device.name} no longer carries traffic for other networks`,
        intent: 'success',
      });
      await deviceResource.refresh();
      return true;
    } catch (error) {
      console.error('Failed to change the routes of the device:', error);
      toast({ text: 'Failed to change the networks: ' + errorMessage(error), intent: 'error' });
      return false;
    }
  };

  const toggleSelected = (device: Device.AsObject) => {
    const next = new Set(selected);
    const key = deviceKey(device);
    if (!next.delete(key)) {
      next.add(key);
    }
    setSelected(next);
  };

  const selectedDevices = matchingDevices.filter((device) => selected.has(deviceKey(device)));
  const allSelected = matchingDevices.length > 0 && selectedDevices.length === matchingDevices.length;

  // The header box ticks everything the search and the filter leave, not only
  // the page in view: finding the devices of one user and acting on all of
  // them is what this is for, and they rarely fit on one page.
  const toggleSelectedAll = () => {
    setSelected(allSelected ? new Set() : new Set(matchingDevices.map(deviceKey)));
  };

  // bulk runs one action over everything that is ticked and says how it went.
  // A failure in the middle does not stop the rest: the others have nothing to
  // do with it, and leaving half a selection untouched is worse than saying
  // that two of twelve did not work.
  const bulk = async (question: string, action: (device: Device.AsObject) => Promise<unknown>, done: string) => {
    const devices = selectedDevices;
    if (devices.length === 0 || !(await confirm(question))) {
      return;
    }
    setWorking(true);
    try {
      const result = await runAll(devices, action);
      toast({
        text: result.failed
          ? `${count(result.done, 'device')} ${done}, ${result.failed} failed`
          : `${count(result.done, 'device')} ${done}`,
        intent: result.failed ? 'error' : 'success',
      });
      setSelected(new Set());
      await userResource.refresh();
      await deviceResource.refresh();
    } finally {
      setWorking(false);
    }
  };

  const blockSelected = (blocked: boolean) => {
    const revoked = blocked ? [] : revokedOwners(selectedDevices);
    return bulk(
      blocked
        ? `Block ${count(selectedDevices.length, 'device')}? They stop connecting at once. Nothing is deleted - you can unblock them later.`
        : `Let ${count(selectedDevices.length, 'device')} connect again? The configurations their users have keep working.` +
            (revoked.length
              ? ` The access of ${revoked.join(', ')} was taken away, and this gives it back: they can sign in again.`
              : ''),
      (device) =>
        grpc.devices.setDeviceAccess({
          name: device.name,
          owner: { value: device.owner },
          clearExpiresAt: false,
          disabled: { value: blocked },
        }),
      blocked ? 'blocked' : 'unblocked',
    );
  };

  const deleteSelected = () =>
    bulk(
      `Delete ${count(selectedDevices.length, 'device')}? This cannot be undone, and their users have to set up a new device to connect again.`,
      (device) => grpc.devices.deleteDevice({ name: device.name, owner: { value: device.owner } }),
      'deleted',
    );

  const deleteDevice = async (device: Device.AsObject) => {
    if (
      await confirm(
        'Are you sure you want to delete ' + device.name + ' from ' + whoIs(device.ownerName, device.owner) + '?',
      )
    ) {
      try {
        await grpc.devices.deleteDevice({
          name: device.name,
          owner: { value: device.owner },
        });
        await deviceResource.refresh();
      } catch (error) {
        console.error('Failed to delete device:', error);
        toast({ text: 'Failed to delete the device: ' + errorMessage(error), intent: 'error' });
      }
    }
  };

  if (AppState.loadingError) {
    return <Error message={AppState.loadingError} />;
  }
  if (!deviceResource.current || !userResource.current) {
    return <Loading />;
  }
  const allDevices = deviceResource.current;
  const allUsers = userResource.current;
  const matchingUsers = filterUsers(allUsers, userQuery);
  const devices = matchingDevices.slice(devicePage * devicesPerPage, (devicePage + 1) * devicesPerPage);
  const users = matchingUsers.slice(userPage * usersPerPage, (userPage + 1) * usersPerPage);

  // show the provider column when there is more than 1 provider in use, i.e.
  // not all devices are from the same auth provider. Taken from all of them,
  // so that a column does not come and go while somebody searches.
  const showProviderCol =
    allDevices.length >= 2 && allDevices.some((d) => d.ownerProvider !== allDevices[0].ownerProvider);

  return (
    <div style={{ display: 'grid', gridGap: 25, gridAutoFlow: 'row' }}>
      <Typography variant="h5" component="h5">
        Devices
        <Typography component="span">
          {' '}
          ({allDevices.filter((p) => p.connected).length} of {allDevices.length} online
          {matchingDevices.length !== allDevices.length && `, ${matchingDevices.length} shown`})
        </Typography>
      </Typography>

      <Stack direction="row" spacing={2} sx={{ flexWrap: 'wrap', rowGap: 2 }}>
        <TextField
          size="small"
          label="Search devices"
          placeholder="name, owner, address"
          value={deviceQuery}
          onChange={(event) => setDeviceQuery(event.target.value)}
          slotProps={{
            input: {
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon fontSize="small" />
                </InputAdornment>
              ),
            },
          }}
          sx={{ minWidth: 280 }}
        />
        <TextField
          select
          size="small"
          label="Show"
          value={deviceState}
          onChange={(event) => setDeviceState(event.target.value as DeviceState)}
          sx={{ minWidth: 180 }}
        >
          <MenuItem value="all">All devices</MenuItem>
          <MenuItem value="connected">Connected</MenuItem>
          <MenuItem value="blocked">Blocked or expired</MenuItem>
          <MenuItem value="routing">Carrying networks</MenuItem>
        </TextField>
      </Stack>

      {selectedDevices.length > 0 && (
        <Stack
          direction="row"
          spacing={1}
          sx={{ alignItems: 'center', flexWrap: 'wrap', p: 1, mb: 1, borderRadius: 1, bgcolor: 'action.selected' }}
        >
          <Typography sx={{ flexGrow: 1 }}>{count(selectedDevices.length, 'device')} selected</Typography>
          {/* named for what they act on: the rows carry a Block and a Delete
              of their own, and the two must not be mistaken for each other */}
          <Button variant="outlined" color="secondary" disabled={working} onClick={() => blockSelected(true)}>
            Block selected
          </Button>
          <Button variant="outlined" color="primary" disabled={working} onClick={() => blockSelected(false)}>
            Unblock selected
          </Button>
          <Button variant="outlined" color="error" disabled={working} onClick={deleteSelected}>
            Delete selected
          </Button>
          <Button disabled={working} onClick={() => setSelected(new Set())}>
            Clear
          </Button>
        </Stack>
      )}

      <TableContainer>
        <Table stickyHeader>
          <TableHead>
            <TableRow>
              <TableCell padding="checkbox">
                <Checkbox
                  slotProps={{ input: { 'aria-label': 'Select every device shown' } }}
                  checked={allSelected}
                  indeterminate={selectedDevices.length > 0 && !allSelected}
                  onChange={toggleSelectedAll}
                />
              </TableCell>
              <TableCell></TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'ownerName'}
                  direction={sortBy === 'ownerName' ? sortOrder : 'asc'}
                  onClick={() => requestSort('ownerName')}
                >
                  Owner
                </TableSortLabel>
              </TableCell>
              {showProviderCol && (
                <TableCell>
                  <TableSortLabel
                    active={sortBy === 'ownerProvider'}
                    direction={sortBy === 'ownerProvider' ? sortOrder : 'asc'}
                    onClick={() => requestSort('ownerProvider')}
                  >
                    Auth provider
                  </TableSortLabel>
                </TableCell>
              )}
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'name'}
                  direction={sortBy === 'name' ? sortOrder : 'asc'}
                  onClick={() => requestSort('name')}
                >
                  Device
                </TableSortLabel>
              </TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'connected'}
                  direction={sortBy === 'connected' ? sortOrder : 'asc'}
                  onClick={() => requestSort('connected')}
                >
                  Connected
                </TableSortLabel>
              </TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'address'}
                  direction={sortBy === 'address' ? sortOrder : 'asc'}
                  onClick={() => requestSort('address')}
                >
                  Local address
                </TableSortLabel>
              </TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'endpoint'}
                  direction={sortBy === 'endpoint' ? sortOrder : 'asc'}
                  onClick={() => requestSort('endpoint')}
                >
                  Last endpoint
                </TableSortLabel>
              </TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'download'}
                  direction={sortBy === 'download' ? sortOrder : 'asc'}
                  onClick={() => requestSort('download')}
                >
                  Download
                </TableSortLabel>
                {' / '}
                <TableSortLabel
                  active={sortBy === 'upload'}
                  direction={sortBy === 'upload' ? sortOrder : 'asc'}
                  onClick={() => requestSort('upload')}
                >
                  Upload
                </TableSortLabel>
              </TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'lastHandshakeTime'}
                  direction={sortBy === 'lastHandshakeTime' ? sortOrder : 'asc'}
                  onClick={() => requestSort('lastHandshakeTime')}
                >
                  Last seen
                </TableSortLabel>
              </TableCell>
              <TableCell>Networks</TableCell>
              <TableCell>
                <TableSortLabel
                  active={sortBy === 'access'}
                  direction={sortBy === 'access' ? sortOrder : 'asc'}
                  onClick={() => requestSort('access')}
                >
                  Access
                </TableSortLabel>
              </TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {devices.map((device, i) => (
              <TableRow key={i} selected={selected.has(deviceKey(device))}>
                <TableCell padding="checkbox">
                  <Checkbox
                    slotProps={{
                      input: { 'aria-label': `Select ${device.name} of ${device.ownerName || device.owner}` },
                    }}
                    checked={selected.has(deviceKey(device))}
                    onChange={() => toggleSelected(device)}
                  />
                </TableCell>
                <TableCell>
                  <Avatar style={{ backgroundColor: device.connected ? '#76de8a' : '#bdbdbd' }}>
                    {/* <DonutSmallIcon /> */}
                    {device.connected ? <WifiIcon /> : <WifiOffIcon />}
                  </Avatar>
                </TableCell>
                <TableCell component="th" scope="row">
                  {device.ownerName || device.ownerEmail || device.owner}
                  <AccountName shown={device.ownerName || device.ownerEmail} account={device.owner} />
                </TableCell>
                {showProviderCol && <TableCell>{device.ownerProvider}</TableCell>}
                <TableCell>{device.name}</TableCell>
                <TableCell>{device.connected ? 'yes' : 'no'}</TableCell>
                <TableCell>{device.address}</TableCell>
                <TableCell>{device.endpoint}</TableCell>
                <TableCell>
                  {numeral(device.transmitBytes).format('0b')} / {numeral(device.receiveBytes).format('0b')}
                </TableCell>
                <TableCell>{lastSeen(device.lastHandshakeTime)}</TableCell>
                <TableCell>{device.routes?.length ? device.routes.join(', ') : '-'}</TableCell>
                <TableCell>
                  <AccessCell device={device} />
                </TableCell>
                <TableCell>
                  <Stack direction="row" spacing={1}>
                    <Button
                      variant="outlined"
                      color={device.disabled ? 'primary' : 'secondary'}
                      onClick={() => toggleBlocked(device)}
                    >
                      {device.disabled ? 'Unblock' : 'Block'}
                    </Button>
                    <Button variant="outlined" color="secondary" onClick={() => setExpiryDevice(device)}>
                      Expiry
                    </Button>
                    <Button variant="outlined" color="secondary" onClick={() => setRoutesDevice(device)}>
                      Networks
                    </Button>
                    <Button variant="outlined" color="secondary" onClick={() => deleteDevice(device)}>
                      Delete
                    </Button>
                  </Stack>
                </TableCell>
              </TableRow>
            ))}
            {devices.length === 0 && (
              <TableRow>
                <TableCell colSpan={13}>
                  <Typography color="text.secondary">No device matches what you are looking for.</Typography>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
        <TablePagination
          component="div"
          count={matchingDevices.length}
          page={devicePage}
          onPageChange={(_, page) => setDevicePage(page)}
          rowsPerPage={devicesPerPage}
          rowsPerPageOptions={[25, 50, 100]}
          onRowsPerPageChange={(event) => {
            setDevicesPerPage(parseInt(event.target.value, 10));
            setDevicePage(0);
          }}
        />
      </TableContainer>

      <Typography variant="h5" component="h5">
        Users
        <Typography component="span">
          {' '}
          ({allUsers.length}
          {matchingUsers.length !== allUsers.length && `, ${matchingUsers.length} shown`})
        </Typography>
      </Typography>

      <TextField
        size="small"
        label="Search users"
        placeholder="name or policy"
        value={userQuery}
        onChange={(event) => setUserQuery(event.target.value)}
        slotProps={{
          input: {
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon fontSize="small" />
              </InputAdornment>
            ),
          },
        }}
        sx={{ maxWidth: 360 }}
      />

      <TableContainer>
        <Table stickyHeader>
          <TableHead>
            <TableRow>
              <TableCell>Name</TableCell>
              <TableCell>Last login</TableCell>
              <TableCell>Policies</TableCell>
              <TableCell>Two-factor</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {users.map((user, i) => (
              <TableRow key={i}>
                <TableCell component="th" scope="row">
                  {user.displayName || user.name}
                  <AccountName shown={user.displayName} account={user.name} />
                  {user.accessRevoked && (
                    <Stack spacing={0.5} sx={{ mt: 0.5, alignItems: 'flex-start' }}>
                      <Chip label="Access revoked" color="error" size="small" />
                      <Typography variant="caption" color="text.secondary">
                        They cannot sign in. Lift the block on one of their devices to give access back.
                      </Typography>
                    </Stack>
                  )}
                </TableCell>
                <TableCell>{lastSeen(user.lastLogin)}</TableCell>
                <TableCell>{user.policies?.length ? user.policies.join(', ') : '-'}</TableCell>
                <TableCell>
                  {user.twoFactor ? <Chip label="On" color="success" size="small" /> : <span>-</span>}
                </TableCell>
                <TableCell>
                  <Stack direction="row" spacing={1}>
                    {/* not on your own row: it would block your own devices
                        and sign you out halfway through, so the server
                        refuses it and the button has nothing to do */}
                    {user.name !== AppState.info?.subject && (
                      <Button
                        variant="outlined"
                        color="warning"
                        onClick={() => revokeAccess(user)}
                        title="Block their devices, revoke their tokens and sign them out"
                      >
                        Revoke access
                      </Button>
                    )}
                    {user.twoFactor && (
                      <Button
                        variant="outlined"
                        color="secondary"
                        onClick={() => resetTwoFactor(user)}
                        title="Remove their second factor, for somebody whose phone is gone"
                      >
                        Reset 2FA
                      </Button>
                    )}
                    <Button variant="outlined" color="secondary" onClick={() => deleteUser(user)}>
                      Delete
                    </Button>
                  </Stack>
                </TableCell>
              </TableRow>
            ))}
            {users.length === 0 && (
              <TableRow>
                <TableCell colSpan={5}>
                  <Typography color="text.secondary">No user matches what you are looking for.</Typography>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
        <TablePagination
          component="div"
          count={matchingUsers.length}
          page={userPage}
          onPageChange={(_, page) => setUserPage(page)}
          rowsPerPage={usersPerPage}
          rowsPerPageOptions={[25, 50, 100]}
          onRowsPerPageChange={(event) => {
            setUsersPerPage(parseInt(event.target.value, 10));
            setUserPage(0);
          }}
        />
      </TableContainer>

      <Typography variant="h5" component="h5">
        Server Info
      </Typography>
      <code>
        <pre>{JSON.stringify(AppState.info, null, 2)}</pre>
      </code>

      {routesDevice && (
        <RoutesDialog
          device={routesDevice}
          onClose={() => setRoutesDevice(undefined)}
          onSubmit={async (routes) => {
            const device = routesDevice;
            if (await setRoutes(device, routes)) {
              setRoutesDevice(undefined);
            }
          }}
        />
      )}

      {expiryDevice && (
        <ExpiryDialog
          device={expiryDevice}
          onClose={() => setExpiryDevice(undefined)}
          onSubmit={async (change, done) => {
            const device = expiryDevice;
            setExpiryDevice(undefined);
            await setAccess(device, change, done);
          }}
        />
      )}
    </div>
  );
});

// AccessCell says whether a device may connect. A device with unlimited access
// is the normal case and shows nothing, so the eye is drawn to the others.
function AccessCell({ device }: { device: Device.AsObject }) {
  const access = deviceAccess(device);
  if (!access) {
    return <>-</>;
  }
  return (
    <Chip
      size="small"
      color={access.blocked ? 'error' : 'warning'}
      label={access.label}
      title={device.expiresAt ? 'Access ends ' + toDate(device.expiresAt).toLocaleString() : undefined}
    />
  );
}

// AccountName adds the account under a name that is not the account's own, so
// that two people with the same display name can be told apart in a table.
function AccountName({ shown, account }: { shown: string | undefined; account: string }) {
  if (!shown || shown === account) {
    return null;
  }
  return (
    <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
      {account}
    </Typography>
  );
}

interface ExpiryDialogProps {
  device: Device.AsObject;
  onClose: () => void;
  onSubmit: (change: Partial<SetDeviceAccessReq.AsObject>, done: string) => void;
}

// ExpiryDialog asks for the day a device's access ends. A date is what an admin
// handing out temporary access thinks in; the time of day is the end of it, so
// the device works through the day the admin picked.
export function ExpiryDialog({ device, onClose, onSubmit }: ExpiryDialogProps) {
  const [day, setDay] = React.useState(device.expiresAt ? isoDay(toDate(device.expiresAt)) : '');

  const submit = (event: React.SubmitEvent) => {
    event.preventDefault();
    const at = endOfDay(day);
    if (!at) {
      return;
    }
    onSubmit({ expiresAt: dateToTimestamp(at) }, `${device.name} may connect until ${at.toLocaleString()}`);
  };

  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="xs">
      <form onSubmit={submit}>
        <DialogTitle>
          Access of {device.name} ({whoIs(device.ownerName, device.owner)})
        </DialogTitle>
        <DialogContent>
          <DialogContentText sx={{ mb: 2 }}>
            The device loses its access at the end of the day you pick. It keeps its key and its address, so it works
            again without the user setting it up anew if you extend the date.
          </DialogContentText>
          <TextField
            autoFocus
            fullWidth
            type="date"
            label="Access ends"
            value={day}
            onChange={(event) => setDay(event.target.value)}
            slotProps={{ inputLabel: { shrink: true }, htmlInput: { min: isoDay(new Date()) } }}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>Cancel</Button>
          {device.expiresAt && (
            <Button
              color="secondary"
              onClick={() => onSubmit({ clearExpiresAt: true }, `The access of ${device.name} no longer expires`)}
            >
              Remove expiry
            </Button>
          )}
          <Button type="submit" variant="contained" disabled={!endOfDay(day)}>
            Save
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

interface RoutesDialogProps {
  device: Device.AsObject;
  onClose: () => void;
  onSubmit: (routes: string[]) => void;
}

// RoutesDialog asks which networks live behind a device - what turns it into a
// site-to-site link or a subnet router. It stays open when the server refuses
// one of them, so the admin can correct it instead of typing it all again.
export function RoutesDialog({ device, onClose, onSubmit }: RoutesDialogProps) {
  const [value, setValue] = React.useState((device.routes ?? []).join(', '));

  const submit = (event: React.SubmitEvent) => {
    event.preventDefault();
    onSubmit(parseRoutes(value));
  };

  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm">
      <form onSubmit={submit}>
        <DialogTitle>
          Networks behind {device.name} ({whoIs(device.ownerName, device.owner)})
        </DialogTitle>
        <DialogContent>
          <DialogContentText sx={{ mb: 2 }}>
            The server sends traffic for these networks to this device, and accepts traffic from them through it. Use it
            for a router that carries a whole site. Leave it empty for an ordinary device.
          </DialogContentText>
          <TextField
            autoFocus
            fullWidth
            multiline
            label="Networks"
            placeholder="192.168.5.0/24, 2001:db8:5::/48"
            helperText="In CIDR notation, separated by commas or new lines"
            value={value}
            onChange={(event) => setValue(event.target.value)}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="contained">
            Save
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

// parseRoutes splits what was typed into networks. What they are is decided by
// the server - it knows the VPN's own networks, the server's own, and what
// another device already carries.
export function parseRoutes(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((route) => route.trim())
    .filter((route) => route !== '');
}

// isoDay formats a date the way the date input expects it, in local time - not
// toISOString, which would name the previous day west of UTC.
export function isoDay(date: Date): string {
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${date.getFullYear()}-${month}-${day}`;
}

// endOfDay turns the picked day into the moment access ends: its last second,
// in the admin's own time zone. It returns undefined for an empty or unparsable
// input, and for a day that has already passed - the server refuses those, and
// blocking a device is how access is ended now.
export function endOfDay(day: string, now: Date = new Date()): Date | undefined {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!match) {
    return undefined;
  }
  const at = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]), 23, 59, 59);
  if (Number.isNaN(at.getTime()) || at <= now) {
    return undefined;
  }
  return at;
}

// DeviceState is what the table is narrowed down to besides the search.
export type DeviceState = 'all' | 'connected' | 'blocked' | 'routing';

// filterDevices keeps the devices a search and a state filter leave. The
// search looks at everything an admin is likely to have in front of them: the
// name of the device, who it belongs to however they are named, its addresses
// and the networks behind it.
export function filterDevices(
  devices: Device.AsObject[] | null | undefined,
  query: string,
  state: DeviceState,
  now: Date = new Date(),
): Device.AsObject[] {
  if (!devices) {
    return [];
  }

  const needle = query.trim().toLowerCase();
  return devices.filter((device) => {
    switch (state) {
      case 'connected':
        if (!device.connected) return false;
        break;
      case 'blocked':
        if (!deviceAccess(device, now)?.blocked) return false;
        break;
      case 'routing':
        if (!device.routes?.length) return false;
        break;
    }

    if (needle === '') {
      return true;
    }
    return [
      device.name,
      device.owner,
      device.ownerName,
      device.ownerEmail,
      device.ownerProvider,
      device.address,
      device.endpoint,
      ...(device.routes ?? []),
    ].some((field) => field?.toLowerCase().includes(needle));
  });
}

// filterUsers keeps the users a search leaves, by what they are called and by
// the policies they are in - "who is in contractors" is a question an admin
// asks of this table.
export function filterUsers(users: User.AsObject[] | null | undefined, query: string): User.AsObject[] {
  if (!users) {
    return [];
  }

  const needle = query.trim().toLowerCase();
  if (needle === '') {
    return users;
  }
  return users.filter((user) =>
    [user.name, user.displayName, ...(user.policies ?? [])].some((field) => field?.toLowerCase().includes(needle)),
  );
}

// sortDevices orders the table by the column its header was last clicked on.
export function sortDevices(
  devices: Device.AsObject[] | null | undefined,
  sortBy: SortColumn,
  sortOrder: 'asc' | 'desc',
): Device.AsObject[] {
  if (!devices) {
    return [];
  }

  // sortBy also covers the derived columns handled below, which are not keys
  // of Device.AsObject, so look the value up dynamically and keep only what
  // the comparisons further down can actually handle.
  const valueOf = (device: Device.AsObject): string | number | undefined => {
    if (sortBy === 'lastHandshakeTime') {
      return device.lastHandshakeTime ? device.lastHandshakeTime.seconds : 0;
    }
    if (sortBy === 'download') {
      return device.transmitBytes;
    }
    if (sortBy === 'upload') {
      return device.receiveBytes;
    }
    if (sortBy === 'connected') {
      return device.connected ? 1 : 0;
    }
    if (sortBy === 'access') {
      return accessRank(device);
    }
    const raw = (device as unknown as Record<string, unknown>)[sortBy];
    return typeof raw === 'string' || typeof raw === 'number' ? raw : undefined;
  };

  return [...devices].sort((a, b) => {
    const aValue = valueOf(a);
    const bValue = valueOf(b);

    if (aValue === bValue) return 0;
    if (aValue === undefined) return sortOrder === 'asc' ? 1 : -1;
    if (bValue === undefined) return sortOrder === 'asc' ? -1 : 1;

    if (typeof aValue === 'string' && typeof bValue === 'string') {
      return sortOrder === 'asc' ? aValue.localeCompare(bValue) : bValue.localeCompare(aValue);
    }
    if (bValue < aValue) {
      return sortOrder === 'asc' ? 1 : -1;
    }
    if (bValue > aValue) {
      return sortOrder === 'asc' ? -1 : 1;
    }
    return 0;
  });
}
