#!/usr/bin/env ruby
# frozen_string_literal: true

# Runs the lutaml-testsuite checks against the published lutaml gem and
# emits a lutaml-runner-result-v1 record. Set LUTAML_RUNNER_RESULT to a path to
# also write the record to a file for tools/conformance_report.py.

require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "tmpdir"
require "lutaml/model"
require "lutaml/lml"
require "lutaml/model/lml"

RUNNER_SCHEMA = "lutaml-runner-result-v1"
ROOT = File.expand_path("../..", __dir__)

def platform_info
  host_os = RbConfig::CONFIG["host_os"].to_s
  os =
    if host_os.match?(/linux/i)
      "linux"
    elsif host_os.match?(/darwin/i)
      "macos"
    elsif host_os.match?(/mswin|mingw|cygwin/i)
      "windows"
    else
      "other"
    end
  cpu = RbConfig::CONFIG["host_cpu"].to_s
  arch =
    case cpu
    when /x86_64|amd64|x64/i then "x86_64"
    when /aarch64|arm64/i then "arm64"
    else cpu.empty? ? "unknown" : cpu
    end
  info = { "os" => os, "arch" => arch }
  image_os = ENV["ImageOS"]
  info["os_version"] = image_os unless image_os.nil? || image_os.empty?
  label = ENV["LUTAML_PLATFORM_LABEL"]
  info["label"] = label unless label.nil? || label.empty?
  info
end

def emit_result(payload)
  path = ENV["LUTAML_RUNNER_RESULT"]
  unless path.nil? || path.empty?
    FileUtils.mkdir_p(File.dirname(File.expand_path(path)))
    File.binwrite(path, "#{JSON.pretty_generate(payload)}\n")
  end
  puts JSON.generate(payload)
end

normalize_xml = lambda do |text|
  text.gsub(/>\s+</, "><").strip
end

run_core_case = lambda do |entry, classes|
  model_id = entry.fetch("model_id")
  format = entry.fetch("format")
  profile = entry.fetch("wire_profile")
  klass = classes.fetch(model_id)
  if entry["expected_error"]
    actual = nil
    begin
      klass.public_send("from_#{format}", entry.fetch("input"))
    rescue JSON::ParserError, Lutaml::Model::InvalidFormatError
      actual = {
        "reason" => "invalid_document",
        "model_id" => model_id,
        "format" => format,
        "location" => "/input",
      }
    end
    equal = actual == entry["expected_error"]
    return [equal, equal ? nil : "error mismatch: #{actual.inspect}"]
  end

  input = entry.fetch("input")
  if profile == "portable-exact-json-v1"
    parsed = JSON.parse(input)
    count = parsed.fetch("count")
    unless count.is_a?(String) && count.match?(/\A-?(?:0|[1-9][0-9]*)\z/)
      return [false, "portable integer requires decimal string"]
    end
    parsed["count"] = Integer(count, 10)
    input = JSON.generate(parsed)
  end
  record = klass.public_send("from_#{format}", input)
  data = klass.attributes.each_key.to_h do |name|
    value = record.public_send(name)
    [name.to_s, value.is_a?(Integer) ? value.to_s : value]
  end
  output =
    if profile == "portable-exact-json-v1"
      Lutaml::Model::Lml.portable_json(record)
    else
      record.public_send("to_#{format}")
    end
  return [false, "typed data mismatch"] unless data == entry.fetch("expected_data")

  expected = entry.fetch("expected_output")
  equal =
    case entry.fetch("comparison")
    when "data" then JSON.parse(output) == JSON.parse(expected)
    when "xml_tree" then normalize_xml.call(output) == normalize_xml.call(expected)
    when "bytes" then output.b == expected.b
    else false
    end
  [equal, equal ? nil : "output mismatch"]
rescue StandardError => e
  [false, "#{e.class}: #{e.message}"]
end

results = []
cases = []
failures = []
profiles = []
source_revision = ENV["GITHUB_SHA"]
source_revision = nil if source_revision.nil? || source_revision.empty?

record_check = lambda do |id, condition, message|
  status = condition ? "PASS" : "FAIL"
  results << { "id" => id, "status" => status }
  if condition
    true
  else
    failures << "#{id}: #{message}"
    false
  end
end

begin
  shop = File.read(File.join(ROOT, "corpus/lml/shop/shop.lml"))
  expected_json = File.read(File.join(ROOT, "corpus/lml/shop/expected.json"))
  document = Lutaml::Lml.parse_document(shop)
  record_check.call("lml.shop.parse", document.is_a?(Lutaml::Lml::Document),
                    "shop parses to LML Document")
  record_check.call("lml.shop.json", document.to_json == expected_json,
                    "shop JSON transfer matches expected.json")
  compiled = Lutaml::Lml.compile(shop)
  record_check.call("lml.shop.compile", compiled.key?("Item"),
                    "shop compiles Item class")

  kv_source = File.read(File.join(ROOT, "corpus/lml/kv_model.lml"))
  kv_expected = File.read(File.join(ROOT, "corpus/lml/kv_model.expected.json")).strip
  kv = Lutaml::Lml.compile(kv_source)
  person = kv["Person"].from_json(kv_expected)
  record_check.call("lml.kv.hydrate",
                    person.name == "Ada" && person.count == 2,
                    "kv model hydration")
  record_check.call("lml.kv.json", person.to_json == kv_expected,
                    "kv model JSON emission")

  generator = File.join(ROOT, "corpus/lml_conformance/ruby_portable_interop.generator.rb")
  fixture = File.join(ROOT, "corpus/lml_conformance/ruby_portable_interop.json")
  Dir.mktmpdir do |dir|
    out = File.join(dir, "interop.json")
    _stdout, stderr, status = Open3.capture3(RbConfig.ruby, generator, out)
    record_check.call("portable_interop.golden", status.success?,
                      "portable interop generator succeeds: #{stderr}")
    record_check.call("portable_interop.fixture",
                      File.binread(out) == File.binread(fixture),
                      "registered portable interop golden matches fixture")
  end

  core_dir = File.join(ROOT, "corpus/lml_conformance/core")
  core_index = JSON.parse(File.read(File.join(core_dir, "index.json")))
  target_profiles = core_index.dig("target_profiles", "ruby")
  profiles = Array(target_profiles) if target_profiles.is_a?(Array)
  core_schema = JSON.parse(File.read(File.join(core_dir, "schema.json")))
  core_classes = Lutaml::Model::Lml.import_bundle(core_schema)
  core_index.fetch("cases").each do |entry|
    ok, detail = run_core_case.call(entry, core_classes)
    status = ok ? "PASS" : "FAIL"
    check = { "id" => entry.fetch("id"), "status" => status }
    check["detail"] = detail if detail
    results << check
    case_result = { "id" => entry.fetch("id"), "status" => status }
    if ok && entry["expected_error"]
      case_result["reason"] = entry["expected_error"]["reason"]
    end
    case_result["detail"] = detail if detail
    cases << case_result
    failures << "#{entry['id']}: #{detail}" unless ok
  end
rescue StandardError => e
  failures << "runner error: #{e.class}: #{e.message}"
end

payload = {
  "runner_schema" => RUNNER_SCHEMA,
  "schema_version" => 1,
  "runtime" => "ruby",
  "runtime_version" => RUBY_VERSION,
  "package" => "lutaml",
  "package_version" => Lutaml::Model::VERSION,
  "platform" => platform_info,
  "suite" => { "manifest_suite" => 1, "source_revision" => source_revision },
  "profiles" => profiles,
  "status" => failures.empty? ? "PASS" : "FAIL",
  "checks" => results.length,
  "results" => results,
  "cases" => cases,
  "errors" => failures,
}
emit_result(payload)
exit(payload["status"] == "PASS" ? 0 : 1)
