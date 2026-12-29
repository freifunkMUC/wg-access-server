import { describe, expect, it } from 'vitest';
import { create } from '@bufbuild/protobuf';
import { Code, ConnectError } from '@connectrpc/connect';
import { accessRank, deviceAccess, errorMessage, formatBytes, lastSeen, toJson } from './Util';
import { dateToTimestamp } from './Api';
import { InfoResSchema } from './sdk/server_pb';

describe('errorMessage', () => {
  it('leaves the code out of the message of an API error', () => {
    expect(errorMessage(new ConnectError('Device name already taken.', Code.AlreadyExists))).toBe(
      'Device name already taken.',
    );
  });

  it('reads the message of an error-like object', () => {
    expect(errorMessage({ code: 2, message: 'Device name already taken.' })).toBe('Device name already taken.');
  });

  it('reads the message of an Error', () => {
    expect(errorMessage(new Error('boom'))).toBe('boom');
  });

  it('falls back to the string form of anything else', () => {
    expect(errorMessage('plain string')).toBe('plain string');
    expect(errorMessage(undefined)).toBe('undefined');
  });
});

describe('lastSeen', () => {
  it('reports a device that never connected', () => {
    expect(lastSeen(undefined)).toBe('Never');
  });

  it('describes how long ago the handshake was', () => {
    const anHourAgo = new Date(Date.now() - 60 * 60 * 1000);
    expect(lastSeen(dateToTimestamp(anHourAgo))).toMatch(/hour ago$/);
  });
});

describe('deviceAccess', () => {
  it('says nothing about a device that may connect and stays that way', () => {
    expect(deviceAccess({ disabled: false })).toBeUndefined();
  });

  it('reports a device an admin blocked', () => {
    expect(deviceAccess({ disabled: true })).toEqual({ blocked: true, label: 'Blocked' });
  });

  // a blocked device is blocked, whatever its expiry says
  it('prefers the block over the expiry date', () => {
    const inAnHour = new Date(Date.now() + 60 * 60 * 1000);
    expect(deviceAccess({ disabled: true, expiresAt: dateToTimestamp(inAnHour) })?.label).toBe('Blocked');
  });

  it('reports an expiry date that has passed', () => {
    const anHourAgo = new Date(Date.now() - 60 * 60 * 1000);
    expect(deviceAccess({ expiresAt: dateToTimestamp(anHourAgo) })).toEqual({ blocked: true, label: 'Expired' });
  });

  // still connecting, but the admin should see it coming
  it('says when access is going to end', () => {
    const inTwoDays = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000);
    const access = deviceAccess({ expiresAt: dateToTimestamp(inTwoDays) });
    expect(access?.blocked).toBe(false);
    expect(access?.label).toMatch(/^Expires in 2 days$/);
  });
});

describe('accessRank', () => {
  // sorting the column descending has to bring the devices that cannot
  // connect to the top
  it('ranks blocked devices above the ones that only expire later', () => {
    const anHourAgo = new Date(Date.now() - 60 * 60 * 1000);
    const inTwoDays = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000);

    expect(accessRank({ disabled: false })).toBe(0);
    expect(accessRank({ expiresAt: dateToTimestamp(inTwoDays) })).toBe(1);
    expect(accessRank({ expiresAt: dateToTimestamp(anHourAgo) })).toBe(2);
    expect(accessRank({ disabled: true })).toBe(2);
  });
});

describe('formatBytes', () => {
  // the expected values are what numeral 2.0.6 returned for the format '0b'
  it.each([
    [0, '0B'],
    [1, '1B'],
    [999, '999B'],
    [1000, '1KB'],
    [1499, '1KB'],
    [1500, '2KB'],
    [2500, '3KB'],
    [999499, '999KB'],
    [999500, '1000KB'],
    [999999, '1000KB'],
    [1000000, '1MB'],
    [1234567890, '1GB'],
    [5e12, '5TB'],
    [7.5e15, '8PB'],
    // more than an int64 counter can hold
    [2 ** 63, '9EB'],
  ])('writes %d as %s', (bytes, expected) => {
    expect(formatBytes(bytes)).toBe(expected);
  });
});

describe('toJson', () => {
  it('writes a message without its type and int64 values as numbers', () => {
    const info = create(InfoResSchema, { host: '', inactiveDeviceGracePeriod: { seconds: 31536000n }, buildInfo: {} });
    const json = JSON.parse(toJson(info));
    expect(json.host).toBe('');
    expect(json.inactiveDeviceGracePeriod).toEqual({ seconds: 31536000, nanos: 0 });
    expect(json.buildInfo).toEqual({ version: '', commit: '' });
    expect(json).not.toHaveProperty('$typeName');
    // unset is not the same as empty
    expect(json).not.toHaveProperty('apiTokenMaxLifetime');
  });
});
