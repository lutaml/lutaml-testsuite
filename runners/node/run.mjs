import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const glueDir = resolve(process.env.WASM_PORTABLE_OUT ?? resolve(root, 'target/wasm-portable'));
const require = createRequire(import.meta.url);
const wasm = require(resolve(glueDir, 'lutaml_rs.js'));

let checks = 0;
function assert(condition, message) {
  if (!condition) throw new Error(`FAIL: ${message}`);
  checks += 1;
}
const read = path => readFileSync(resolve(root, path), 'utf8');

const version = wasm.portable_generator_version();
const pin = wasm.portable_checksum_pin();
wasm.portable_initialize(version, pin);

const interop = JSON.parse(read('corpus/lml_conformance/ruby_portable_interop.json'));
const summary = JSON.parse(wasm.portable_load_declaration(JSON.stringify(interop.bundle)));
assert(summary.checksum === 'sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32',
  'interop bundle checksum');
for (const output of interop.outputs) {
  assert(wasm.portable_round_trip_json(summary.handle, 'Interop::Rec@default', output) === output,
    'portable interop round trip');
}

const shop = read('corpus/lml/shop/shop.lml');
assert(wasm.portable_lml_to_json(shop) === read('corpus/lml/shop/expected.json'),
  'shop JSON transfer');
assert(wasm.portable_lml_canonical(shop) === read('corpus/lml/shop/expected.lml'),
  'shop canonical LML');
assert(wasm.portable_lml_canonical_sha256(shop) ===
  '6cf77a9e3527f5cf212db25c76a15d7c0b6b5fe394c6713a23011e5be85a0a30',
  'shop canonical sha256');

console.log(JSON.stringify({ runtime: 'node-wasm', version: process.version, checks, status: 'PASS' }));
