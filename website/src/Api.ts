import { Timestamp } from 'google-protobuf/google/protobuf/timestamp_pb';
import { createClient } from '@connectrpc/connect';
import { createGrpcWebTransport } from '@connectrpc/connect-web';
import { Devices } from './sdk/devices_pb';
import { Server } from './sdk/server_pb';
import { Sessions } from './sdk/sessions_pb';
import { Tokens } from './sdk/tokens_pb';
import { Users } from './sdk/users_pb';

const backend = window.location.origin + '/api';

const transport = createGrpcWebTransport({ baseUrl: backend });

export const grpc = {
  server: createClient(Server, transport),
  users: new Users(backend),
  devices: new Devices(backend),
  sessions: new Sessions(backend),
  tokens: new Tokens(backend),
};

// https://github.com/SafetyCulture/grpc-web-devtools
declare global {
  interface Window {
    __GRPCWEB_DEVTOOLS__?: (clients: unknown[]) => void;
  }
}

const devtools = window.__GRPCWEB_DEVTOOLS__;
if (devtools) {
  devtools([grpc.users, grpc.devices, grpc.sessions, grpc.tokens]);
}

// utils
export function toDate(timestamp: Timestamp.AsObject): Date {
  const t = new Timestamp();
  t.setSeconds(timestamp.seconds);
  t.setNanos(timestamp.nanos);
  return t.toDate();
}

export function dateToTimestamp(date: Date): Timestamp.AsObject {
  return {
    seconds: Math.round(date.getTime() / 1000),
    nanos: 0,
  };
}
