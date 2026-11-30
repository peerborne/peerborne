import { execFile } from 'node:child_process';

const MAX_REPORTED_OUTPUT = 32 * 1024;

/**
 * Run a `node --test` fixture and reject with the tail of its output, which
 * names the failing scenario and assertion, when it fails or times out.
 * `nodeOptions`, such as `['--import', 'tsx']`, precede the test flags.
 */
export function runNodeTestFixture(
  fixture: string,
  timeout: number,
  testNamePattern?: string,
  nodeOptions: readonly string[] = [],
): Promise<void> {
  const args = [
    ...nodeOptions,
    '--test',
    ...(testNamePattern === undefined
      ? []
      : [`--test-name-pattern=${testNamePattern}`]),
    fixture,
  ];
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      args,
      { timeout, maxBuffer: 64 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error === null) {
          resolve();
          return;
        }
        reject(
          new Error(
            [
              error.message,
              String(stdout).slice(-MAX_REPORTED_OUTPUT),
              String(stderr).slice(-MAX_REPORTED_OUTPUT),
            ].join('\n'),
          ),
        );
      },
    );
  });
}
