import { expect, test } from 'vitest';
import { follow, Places } from './page';

const at = (x: number, y: number) => ({ x, y, w: 100, h: 40 });

test('a press counts if the button was there for a while', () => {
  const [close, decline, other, open] = [{}, {}, {}, {}];
  const places = new Places<object>();
  places.look(0, [[close, at(0, 0)], [decline, at(0, 50)]]);
  // It has only just opened.
  expect(places.has(300, close, 10, 10)).toBe(false);
  expect(places.has(400, close, 10, 10)).toBe(true);
  // Buttons come all the time: that one stays where it is.
  for (let now = 400; now < 2000; now += 100) {
    places.look(now, [[close, at(0, 0)], [decline, at(0, 50)], [{}, at(0, 200)]]);
    expect(places.has(now + 1, close, 10, 10)).toBe(true);
  }
  // Another offer comes above: what's there now isn't what was meant.
  places.look(2000, [[close, at(0, 0)], [other, at(0, 50)], [decline, at(0, 100)]]);
  expect(places.has(2100, other, 10, 60)).toBe(false);
  expect(places.has(2100, decline, 10, 110)).toBe(false);
  expect(places.has(2400, decline, 10, 110)).toBe(true);
  // It moves a little, and is still under the finger.
  places.look(3000, [[decline, at(0, 105)]]);
  expect(places.has(3010, decline, 10, 120)).toBe(true);
  expect(places.has(3010, decline, 10, 142)).toBe(false);
  // It went, and came back.
  places.look(4000, []);
  places.look(4010, [[decline, at(0, 105)]]);
  expect(places.has(4020, decline, 10, 120)).toBe(false);
  expect(places.has(5000, open, 10, 10)).toBe(false);
});

test('what was typed stays, and what wasn’t follows', () => {
  expect(follow('', '', 'Laptop')).toEqual(['Laptop', 'Laptop']);
  expect(follow('My laptop', '', 'Laptop')).toEqual(['My laptop', 'Laptop']);
  expect(follow('Laptop', 'Laptop', 'Other')).toEqual(['Other', 'Other']);
});
