import { expect, test } from 'vitest';
import { avatarLook } from './avatar';

test('someone looks the same in the contact list and in their transfers', () => {
  expect(avatarLook('dev:p1abc')).toEqual(avatarLook('p1abc'));
  expect(avatarLook('near:p1abc')).toEqual(avatarLook('p1abc'));
});

test('different people get a spread of looks', () => {
  const looks = new Set(Array.from({ length: 40 }, (_, i) => JSON.stringify(avatarLook(`peer${i}`))));
  expect(looks.size).toBeGreaterThan(15);
});
