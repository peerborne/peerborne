import { mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

function redact(message) {
  return message
    .replace(/#invite=[A-Za-z0-9_-]+/gu, '#invite=[redacted]')
    .replace(/https?:\/\/[^\s<>"']+/gu, (url) =>
      url.replace(/#.*/u, '#[redacted]'),
    );
}

function reportedPosition(diagnostic, file) {
  if (diagnostic.location?.file === file) {
    const { line, column } = diagnostic.location;
    if (Number.isSafeInteger(line) && Number.isSafeInteger(column))
      return { line, column };
  }
  const marker = `${file}:`;
  for (const frame of diagnostic.stack?.split('\n') ?? []) {
    const offset = frame.indexOf(marker);
    if (offset < 0) continue;
    const match = /^(\d+):(\d+)/u.exec(frame.slice(offset + marker.length));
    if (match) return { line: Number(match[1]), column: Number(match[2]) };
  }
}

export default class ReleaseReporter {
  results = [];
  pending = { stdout: '', stderr: '' };
  activeCase = null;
  infrastructureErrors = 0;
  constructor({ metadataOnly = false, reportDirectory } = {}) {
    this.metadataOnly = metadataOnly;
    this.reportDirectory = reportDirectory;
  }
  writeReport(status) {
    const path = resolve(
      this.reportDirectory ?? process.env.PEERBORNE_RELEASE_REPORT_DIRECTORY,
      'browser.json',
    );
    const evidence = { status, results: this.results };
    if (this.metadataOnly) {
      evidence.activeCase = this.activeCase;
      evidence.infrastructureErrors = this.infrastructureErrors;
    }
    mkdirSync(dirname(path), { recursive: true });
    const temporary = `${path}.tmp`;
    writeFileSync(temporary, `${JSON.stringify(evidence, null, 2)}\n`);
    renameSync(temporary, path);
  }
  onBegin() {
    if (this.metadataOnly) this.writeReport('running');
  }
  onTestBegin(test, result) {
    if (!this.metadataOnly) return;
    this.activeCase = { specLine: test.location.line, retry: result.retry };
    this.writeReport('running');
  }
  onStepBegin(test, _result, step) {
    if (!this.metadataOnly || !this.activeCase) return;
    const position = reportedPosition(step, test.location.file);
    if (!position) return;
    this.activeCase.lastStep = position;
    this.writeReport('running');
  }
  writeDiagnostic(stream, chunk) {
    if (this.metadataOnly) return;
    this.pending[stream] += String(chunk);
    const end = this.pending[stream].lastIndexOf('\n') + 1;
    if (end === 0) return;
    process[stream].write(redact(this.pending[stream].slice(0, end)));
    this.pending[stream] = this.pending[stream].slice(end);
  }
  onStdOut(chunk) {
    this.writeDiagnostic('stdout', chunk);
  }
  onStdErr(chunk) {
    this.writeDiagnostic('stderr', chunk);
  }
  onTestEnd(test, result) {
    const outcome = {
      status: result.status,
      expectedStatus: test.expectedStatus,
      durationMs: result.duration,
      retry: result.retry,
    };
    if (this.metadataOnly) {
      const specLine = test.location.line;
      this.results.push({
        specLine,
        ...outcome,
        failurePositions: result.errors
          .map((error) => reportedPosition(error, test.location.file))
          .filter(Boolean),
        lastStep: this.activeCase?.lastStep,
      });
      this.activeCase = null;
      this.writeReport('running');
      console.log(`${result.status}: Note test at line ${specLine}`);
      return;
    }
    const name = test.titlePath().filter(Boolean).join(' / ');
    this.results.push({ name, ...outcome });
    console.log(`${result.status}: ${name}`);
    for (const error of result.errors)
      console.error(
        redact(error.message ?? 'Release browser assertion failed'),
      );
  }
  onError(error) {
    if (this.metadataOnly) {
      this.infrastructureErrors++;
      this.writeReport('running');
      return;
    }
    console.error(
      redact(error.message ?? 'Release browser infrastructure failed'),
    );
  }
  onEnd(result) {
    for (const stream of ['stdout', 'stderr']) {
      if (this.pending[stream])
        process[stream].write(redact(this.pending[stream]));
      this.pending[stream] = '';
    }
    this.writeReport(result.status);
  }
}
