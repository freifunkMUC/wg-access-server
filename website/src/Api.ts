import { create } from '@bufbuild/protobuf';
import { TimestampSchema } from '@bufbuild/protobuf/wkt';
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
  users: createClient(Users, transport),
  devices: new Devices(backend),
  sessions: createClient(Sessions, transport),
  tokens: createClient(Tokens, transport),
};

// https://github.com/SafetyCulture/grpc-web-devtools
declare global {
  interface Window {
    __GRPCWEB_DEVTOOLS__?: (clients: unknown[]) => void;
  }
}

const devtools = window.__GRPCWEB_DEVTOOLS__;
if (devtools) {
  devtools([grpc.devices]);
}

// utils
// Timestamp is one of either client: the seconds are a bigint in protobuf-es.
export interface Timestamp {
  seconds: number | bigint;
  nanos: number;
}

export function toDate(timestamp: Timestamp): Date {
  return new Date(Number(timestamp.seconds) * 1000 + timestamp.nanos / 1e6);
}

export function dateToTimestamp(date: Date) {
  return create(TimestampSchema, { seconds: BigInt(Math.round(date.getTime() / 1000)) });
}
