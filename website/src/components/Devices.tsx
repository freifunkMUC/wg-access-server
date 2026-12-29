import React from 'react';
import { Alert, Box } from '@mui/material';
import { observer } from 'mobx-react';
import { grpc } from '../Api';
import { errorMessage } from '../Util';
import { usePolling } from '../hooks';
import { DeviceListItem, DeviceListItemSkeleton } from './DeviceListItem';
import { Device } from '../sdk/devices_pb';
import { AddDevice } from './AddDevice';
import { Error } from './Error';

export const Devices = observer(function Devices() {
  // Why the last load failed, kept here and not in the state of the whole
  // application: that one replaces every page with an error, this list and
  // its refreshing included, so that one failed refresh was the end of it -
  // and of an open dialog with a configuration that was just created.
  const [failure, setFailure] = React.useState<string>();
  const loaded = React.useRef<Device.AsObject[] | null>(null);

  const devices = usePolling(30, async () => {
    try {
      const res = await grpc.devices.listDevices({});
      setFailure(undefined);
      loaded.current = res.items;
    } catch (error) {
      console.log('An error occurred:', error);
      setFailure(errorMessage(error));
    }
    // after a failure, what was loaded before stays on the page
    return loaded.current;
  });

  if (failure && !devices.current) {
    return <Error message={failure} />;
  }

  const cards = (children: React.ReactNode) => (
    <Box sx={{ display: 'grid', gap: 3, justifyContent: 'center' }}>
      {failure && (
        <Alert severity="warning" sx={{ gridColumn: 'span 12' }}>
          The list could not be refreshed and may be out of date: {failure}. It is tried again shortly.
        </Alert>
      )}
      <Box sx={{ gridColumn: 'span 12' }}>
        <Box
          sx={{
            display: 'grid',
            gap: 3,
            gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr', md: 'repeat(3, 1fr)', lg: 'repeat(4, 1fr)' },
          }}
        >
          {children}
        </Box>
      </Box>
      <Box sx={{ gridColumn: { xs: 'span 12', sm: 'span 10', md: 'span 10', lg: 'span 6' } }}>
        {/* the form needs no devices, so it works while they load */}
        <AddDevice onAdd={() => devices.refresh()} onRefresh={() => devices.refresh()} />
      </Box>
    </Box>
  );

  if (!devices.current) {
    return cards(
      Array.from({ length: 4 }).map((_, i) => (
        <Box key={i}>
          <DeviceListItemSkeleton />
        </Box>
      )),
    );
  }

  return cards(
    sortByName(devices.current).map((device: Device.AsObject) => (
      <Box key={device.name}>
        <DeviceListItem device={device} onChange={() => devices.refresh()} />
      </Box>
    )),
  );
});

// The storage hands devices out in whatever order it keeps them - SQL puts
// "Tablet" before "iPhone". People expect them alphabetically.
export function sortByName(devices: Device.AsObject[]): Device.AsObject[] {
  return [...devices].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }));
}
