#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "open3"
require "rbconfig"
require "tmpdir"
require "lutaml/model"
require "lutaml/lml"

root = File.expand_path("../..", __dir__)
checks = 0
check = lambda do |condition, message|
  raise "FAIL: #{message}" unless condition

  checks += 1
end

shop = File.read(File.join(root, "corpus/lml/shop/shop.lml"))
expected_json = File.read(File.join(root, "corpus/lml/shop/expected.json"))
document = Lutaml::Lml.parse_document(shop)
check.call(document.is_a?(Lutaml::Lml::Document), "shop parses to LML Document")
check.call(document.to_json == expected_json, "shop JSON transfer matches expected.json")
compiled = Lutaml::Lml.compile(shop)
check.call(compiled.key?("Item"), "shop compiles Item class")

kv_source = File.read(File.join(root, "corpus/lml/kv_model.lml"))
kv_expected = File.read(File.join(root, "corpus/lml/kv_model.expected.json")).strip
kv = Lutaml::Lml.compile(kv_source)
person = kv["Person"].from_json(kv_expected)
check.call(person.name == "Ada" && person.count == 2, "kv model hydration")
check.call(person.to_json == kv_expected, "kv model JSON emission")

generator = File.join(root, "corpus/lml_conformance/ruby_portable_interop.generator.rb")
fixture = File.join(root, "corpus/lml_conformance/ruby_portable_interop.json")
Dir.mktmpdir do |dir|
  out = File.join(dir, "interop.json")
  _stdout, stderr, status = Open3.capture3(RbConfig.ruby, generator, out)
  check.call(status.success?, "portable interop generator succeeds: #{stderr}")
  check.call(File.binread(out) == File.binread(fixture),
             "registered portable interop golden matches fixture")
end

puts JSON.generate(
  runtime: "ruby",
  version: Lutaml::Model::VERSION,
  checks: checks,
  status: "PASS",
)
