import type { Page } from '@playwright/test';

export function failOnRuntimeErrors(
  page: Page,
  errors: string[] = [],
): string[] {
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') {
      errors.push(`console: ${message.text()}`);
    }
  });
  return errors;
}

export function savedNoteButton(page: Page) {
  return page.getByRole('button', {
    name: /^Open (?:saved note(?: \d+)?$|note added )/u,
  });
}
