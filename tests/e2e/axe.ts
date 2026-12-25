import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";

export const axe = (page: Page) =>
  new AxeBuilder({ page }).options({ rules: { "target-size": { enabled: true } } });
