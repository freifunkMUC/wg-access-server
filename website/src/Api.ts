import { create } from '@bufbuild/protobuf';
import { Timestamp, timestampDate, TimestampSchema } from '@bufbuild/protobuf/wkt';
import { createClient } from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';
import { Devices } from './sdk/devices_pb';
import { Server } from './sdk/server_pb';
import { Sessions } from './sdk/sessions_pb';
import { Tokens } from './sdk/tokens_pb';
import { Users } from './sdk/users_pb';

const backend = window.location.origin + '/api';

const transport = createConnectTransport({ baseUrl: backend });

export const grpc = {
  server: createClient(Server, transport),
  users: createClient(Users, transport),
  devices: createClient(Devices, transport),
  sessions: createClient(Sessions, transport),
  tokens: createClient(Tokens, transport),
};

// utils
export function toDate(timestamp: Timestamp): Date {
  return timestampDate(timestamp);
}

export function dateToTimestamp(date: Date): Timestamp {
  return create(TimestampSchema, { seconds: BigInt(Math.round(date.getTime() / 1000)) });
}
