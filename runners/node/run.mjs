import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const glueDir = resolve(process.env.WASM_PORTABLE_OUT ?? resolve(root, 'target/wasm-portable'));
const require = createRequire(import.meta.url);
const wasm = require(resolve(glueDir, 'lutaml_rs.js'));

const RUNNER_SCHEMA = 'lutaml-runner-result-v1';
const results = [];
const failures = [];

function check(id, condition, message) {
  const status = condition ? 'PASS' : 'FAIL';
  results.push({ id, status });
  if (!condition) failures.push(`${id}: ${message}`);
  return condition;
}
const read = path => readFileSync(resolve(root, path), 'utf8');

function envOption(name) {
  const value = process.env[name];
  return value ? value : null;
}
function normalizeOs() {
  if (process.platform === 'linux') return 'linux';
  if (process.platform === 'darwin') return 'macos';
  if (process.platform === 'win32') return 'windows';
  return 'other';
}
function normalizeArch() {
  if (process.arch === 'x64') return 'x86_64';
  if (process.arch === 'arm64') return 'arm64';
  return process.arch || 'unknown';
}

let packageVersion = 'unknown';
try {
  const version = wasm.portable_generator_version();
  const pin = wasm.portable_checksum_pin();
  packageVersion = String(pin);
  wasm.portable_initialize(version, pin);

  const interop = JSON.parse(read('corpus/lml_conformance/ruby_portable_interop.json'));
  const summary = JSON.parse(wasm.portable_load_declaration(JSON.stringify(interop.bundle)));
  check(
    'portable_interop.checksum',
    summary.checksum === 'sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32',
    'interop bundle checksum',
  );
  interop.outputs.forEach((output, index) => {
    check(
      `portable_interop.round_trip.${index}`,
      wasm.portable_round_trip_json(summary.handle, 'Interop::Rec@default', output) === output,
      'portable interop round trip',
    );
  });

  const shop = read('corpus/lml/shop/shop.lml');
  check(
    'lml.shop.json',
    wasm.portable_lml_to_json(shop) === read('corpus/lml/shop/expected.json'),
    'shop JSON transfer',
  );
  check(
    'lml.shop.canonical',
    wasm.portable_lml_canonical(shop) === read('corpus/lml/shop/expected.lml'),
    'shop canonical LML',
  );
  check(
    'lml.shop.canonical_sha256',
    wasm.portable_lml_canonical_sha256(shop) ===
      '6cf77a9e3527f5cf212db25c76a15d7c0b6b5fe394c6713a23011e5be85a0a30',
    'shop canonical sha256',
  );
} catch (error) {
  failures.push(`runner error: ${error && error.message ? error.message : String(error)}`);
}

const status = failures.length === 0 ? 'PASS' : 'FAIL';
const payload = {
  runner_schema: RUNNER_SCHEMA,
  schema_version: 1,
  runtime: 'node-wasm',
  runtime_version: process.version,
  package: 'lutaml-rs',
  package_version: packageVersion,
  platform: {
    os: normalizeOs(),
    arch: normalizeArch(),
    os_version: envOption('ImageOS'),
    label: envOption('LUTAML_PLATFORM_LABEL'),
  },
  suite: {
    manifest_suite: 1,
    source_revision: envOption('GITHUB_SHA'),
  },
  profiles: [],
  status,
  checks: results.length,
  results,
  cases: [],
  errors: failures,
};
const text = JSON.stringify(payload);
const resultPath = envOption('LUTAML_RUNNER_RESULT');
if (resultPath) {
  mkdirSync(dirname(resolve(resultPath)), { recursive: true });
  writeFileSync(resultPath, `${JSON.stringify(payload, null, 2)}\n`);
}
console.log(text);
if (status === 'FAIL') process.exit(1);
