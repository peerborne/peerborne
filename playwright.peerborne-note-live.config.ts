import { defineConfig, devices } from '@playwright/test';

// Invitation URLs must not enter automatic failure-page snapshots.
process.env.PLAYWRIGHT_NO_COPY_PROMPT = '1';

const baseURL = process.env.PEERBORNE_NOTE_LIVE_URL;
if (!baseURL || !/^https:\/\/[^/]+\/$/u.test(baseURL)) {
  throw new Error(
    'PEERBORNE_NOTE_LIVE_URL must be an HTTPS origin ending in a slash',
  );
}

export default defineConfig({
  testDir: './e2e',
  testMatch: 'peerborne-note-live.spec.ts',
  forbidOnly: Boolean(process.env.CI),
  fullyParallel: false,
  workers: 1,
  outputDir: 'verification/results/live-note/playwright-output',
  reporter: [
    [
      './verification/release/reporter.mjs',
      {
        metadataOnly: true,
        reportDirectory: 'verification/results/live-note',
      },
    ],
  ],
  timeout: 180_000,
  expect: { timeout: 60_000 },
  retries: process.env.CI ? 1 : 0,
  use: {
    baseURL,
    actionTimeout: 45_000,
    navigationTimeout: 45_000,
    trace: 'off',
    screenshot: 'off',
    video: 'off',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
