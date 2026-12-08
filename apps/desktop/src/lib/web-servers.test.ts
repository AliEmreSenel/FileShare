import { describe, expect, it } from 'vitest';
import { serverUrl } from './web';

describe('serverUrl', () => {
  it('accepts host names, https links and websocket URLs', () => {
    expect(serverUrl('fs.example.org')).toBe('wss://fs.example.org/v2/ws');
    expect(serverUrl(' https://fs.example.org ')).toBe('wss://fs.example.org/v2/ws');
    expect(serverUrl('http://localhost:8080')).toBe('ws://localhost:8080/v2/ws');
    expect(serverUrl('wss://relay.example.net:7480/v2/ws')).toBe('wss://relay.example.net:7480/v2/ws');
  });

  it('rejects other schemes, credentials and blanks', () => {
    expect(serverUrl('')).toBeNull();
    expect(serverUrl('ftp://fs.example.org')).toBeNull();
    expect(serverUrl('wss://user:pw@fs.example.org/v2/ws')).toBeNull();
  });
});
