import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { backButton } from "./back-button.ts";

type Entry = { state: unknown; href: string };

const PAGE = "https://site.test/";

function browser(moved: (state: unknown) => void) {
  const entries: Entry[] = [{ state: null, href: PAGE }];
  let place = 0;
  const href = () => entries[place]?.href ?? PAGE;
  const waiting: (() => void)[] = [];
  const go = (steps: number) => {
    waiting.push(() => {
      place += steps;
      moved(entries[place]?.state ?? null);
    });
  };
  const add = (state: unknown, address: string) => {
    entries.splice(place + 1, entries.length, { state, href: address });
    place += 1;
  };
  const replace = (state: unknown) => {
    entries[place] = { state, href: href() };
  };
  vi.stubGlobal("location", {
    get href() {
      return href();
    },
  });
  vi.stubGlobal("history", {
    go,
    pushState: (state: unknown) => add(state, href()),
    replaceState: replace,
  });
  return {
    back: () => go(-1),
    followLinkOnPage(fragment: string) {
      const address = `${PAGE}#${fragment}`;
      if (address === href()) replace(null);
      else add(null, address);
      moved(null);
    },
    settle() {
      for (const move of waiting.splice(0)) move();
    },
    place: () => place,
  };
}

const showStart = vi.fn();
let button: ReturnType<typeof backButton>;
let visit: ReturnType<typeof browser>;

beforeEach(() => {
  showStart.mockClear();
  visit = browser((state) => button.moved(state));
  button = backButton(showStart);
});
afterEach(() => vi.unstubAllGlobals());

test("Back leaves a result and shows the start page", () => {
  button.opened();
  visit.back();
  visit.settle();
  expect(showStart).toHaveBeenCalledOnce();
  expect(visit.place()).toBe(0);
});

test("a second scan doesn't need a second Back", () => {
  button.opened();
  button.opened();
  visit.back();
  visit.settle();
  expect(showStart).toHaveBeenCalledOnce();
});

test("Back after a jump link stays on the result", () => {
  button.opened();
  visit.followLinkOnPage("file");
  visit.back();
  visit.settle();
  expect(showStart).not.toHaveBeenCalled();
  visit.back();
  visit.settle();
  expect(showStart).toHaveBeenCalledOnce();
});

test("closing a result takes its entries back, jump links too", () => {
  button.opened();
  visit.followLinkOnPage("file");
  visit.followLinkOnPage("imports");
  button.closed();
  visit.settle();
  expect(visit.place()).toBe(0);
  expect(showStart).not.toHaveBeenCalled();
});

test("the same jump link twice counts once", () => {
  button.opened();
  visit.followLinkOnPage("file");
  visit.followLinkOnPage("file");
  button.closed();
  visit.settle();
  expect(visit.place()).toBe(0);
});

test("a jump link counts again after Back", () => {
  button.opened();
  visit.followLinkOnPage("file");
  visit.back();
  visit.settle();
  visit.followLinkOnPage("file");
  button.closed();
  visit.settle();
  expect(visit.place()).toBe(0);
  expect(showStart).not.toHaveBeenCalled();
});

test("a scan that starts while the page still goes back isn't thrown away", () => {
  button.opened();
  button.closed();
  button.opened();
  visit.settle();
  expect(showStart).not.toHaveBeenCalled();
  expect(visit.place()).toBe(1);
  visit.back();
  visit.settle();
  expect(showStart).toHaveBeenCalledOnce();
});

test("a jump link on the start page changes nothing", () => {
  visit.followLinkOnPage("file");
  visit.back();
  visit.settle();
  expect(showStart).not.toHaveBeenCalled();
});
