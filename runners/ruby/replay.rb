#!/usr/bin/env ruby
# frozen_string_literal: true

# Replays the pinned parity-program corpus packages against the installed
# lutaml gem and emits a lutaml-case-observation-v1 document. The
# differential harness compares these observations with Rust observations
# produced from the lutaml-rs parity report.
#
# Usage:
#   ruby runners/ruby/replay.rb --observations ruby-observation.json
#   ruby runners/ruby/replay.rb --observations out.json --packages core parity

require "digest"
require "fileutils"
require "json"
require "rbconfig"

require "lutaml/model"
require "lutaml/lml"
require "lutaml/model/lml"

ROOT = File.expand_path("../..", __dir__)
OBSERVATION_SCHEMA = "lutaml-case-observation-v1"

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

def load_json(path)
  JSON.parse(File.read(path))
end

def json_normalize(value)
  JSON.parse(JSON.generate(value))
end

def format_available?(klass, method_name)
  klass.methods.include?(method_name.to_sym)
end

def portable_error_reason(error)
  return "invalid_document" if error.is_a?(JSON::JSONError)
  return "invalid_document" if error.is_a?(Lutaml::Model::Error)
  return "invalid_document" if error.is_a?(Lutaml::Model::Lml::RejectedError)
  return "invalid_document" if error.is_a?(TypeError) || error.is_a?(ArgumentError)

  "runtime_error"
end

def error_payload(error, model_id, format)
  {
    "reason" => portable_error_reason(error),
    "model_id" => model_id,
    "format" => format,
    "location" => "/input",
    "class" => error.class.name,
    "detail" => error.message.to_s.lines.first.to_s.strip,
  }
end

def skipped_case(case_id, reason)
  {
    "id" => case_id,
    "status" => "skipped",
    "output" => nil,
    "output_sha256" => nil,
    "error" => nil,
    "skip_reason" => reason,
  }
end

def observed_case(case_id, output)
  digest = output.is_a?(String) ? "sha256:#{Digest::SHA256.hexdigest(output)}" : nil
  {
    "id" => case_id,
    "status" => "observed",
    "output" => output,
    "output_sha256" => digest,
    "error" => nil,
    "skip_reason" => nil,
  }
end

def errored_case(case_id, error, model_id, format)
  {
    "id" => case_id,
    "status" => "error",
    "output" => nil,
    "output_sha256" => nil,
    "error" => error_payload(error, model_id, format),
    "skip_reason" => nil,
  }
end

def load_bundle(package)
  bundle_entry = package.fetch("bundle")
  document = load_json(File.join(ROOT, bundle_entry.fetch("file")))
  bundle = bundle_entry["key"] ? document.fetch(bundle_entry["key"]) : document
  # Deep copy so adapters can mutate without touching the fixture.
  bundle = JSON.parse(JSON.generate(bundle))
  substitutions = {}
  if package["adapter"] == "type-substitutions"
    raw = bundle.delete("type_substitutions") || {}
    substitutions = raw
  end
  [bundle, substitutions]
end

def load_cases(package)
  cases_entry = package.fetch("cases")
  document = load_json(File.join(ROOT, cases_entry.fetch("file")))
  prefix = package["prefix"] || package.fetch("name")
  if cases_entry["filter_package"]
    raw_cases = document.fetch("cases").select do |item|
      item["package"] == cases_entry["filter_package"]
    end
    raw_cases.map do |raw|
      {
        "id" => raw.fetch("id"),
        "model_id" => raw.fetch("model_id"),
        "format" => raw.fetch("format"),
        "comparison" => raw.fetch("comparison"),
        "input" => raw["input"],
        "expected_error" => raw["expected_error"],
      }
    end
  else
    raw_cases = cases_entry["key"] ? document.fetch(cases_entry["key"]) : document.fetch("cases")
    raw_cases.map do |raw|
      if package["adapter"] == "model-choices"
        {
          "id" => "#{prefix}/#{raw.fetch('id')}",
          "model_id" => raw.fetch("model_id"),
          "format" => "json",
          "comparison" => "data",
          "input" => JSON.generate(raw.fetch("input")),
          "expected_error" => nil,
        }
      else
        {
          "id" => "#{prefix}/#{raw.fetch('id')}",
          "model_id" => raw.fetch("model_id"),
          "format" => raw.fetch("format"),
          "comparison" => raw.fetch("comparison"),
          "input" => raw["input"],
          "expected_error" => raw["expected_error"],
        }
      end
    end
  end
end

def run_case(entry, classes)
  case_id = entry.fetch("id")
  model_id = entry.fetch("model_id")
  format = entry.fetch("format")
  klass = classes[model_id]
  return skipped_case(case_id, "model #{model_id} not present in imported bundle") if klass.nil?

  from_method = "from_#{format}"
  to_method = "to_#{format}"
  unless format_available?(klass, from_method)
    return skipped_case(case_id, "ruby lutaml exposes no #{from_method} reader")
  end
  unless format_available?(klass, to_method)
    return skipped_case(case_id, "ruby lutaml exposes no #{to_method} writer")
  end

  input = entry["input"]
  input_value =
    if format == "hash"
      input.is_a?(String) ? JSON.parse(input) : json_normalize(input)
    elsif input.is_a?(String)
      input
    else
      JSON.generate(input)
    end

  begin
    record = klass.public_send(from_method, input_value)
    raw_output = klass.public_send(to_method, record)
    output =
      if format == "hash" || !raw_output.is_a?(String)
        json_normalize(raw_output)
      else
        raw_output
      end
    observed_case(case_id, output)
  rescue StandardError => e
    errored_case(case_id, e, model_id, format)
  end
end

def build_observation(package_filter)
  packages_doc = load_json(File.join(ROOT, "corpus/parity_program/packages.json"))
  packages = packages_doc.fetch("packages")
  if package_filter && !package_filter.empty?
    packages = packages.select { |item| package_filter.include?(item.fetch("name")) }
  end
  cases_by_id = {}
  packages.each do |package|
    name = package.fetch("name")
    begin
      bundle, substitutions = load_bundle(package)
      namespace = package["namespace"] == "object" ? Object : nil
      classes = Lutaml::Model::Lml.import_bundle(bundle, namespace: namespace)
      substitutions.each do |from_id, to_id|
        from_class = classes[from_id]
        to_class = classes[to_id]
        next if from_class.nil? || to_class.nil?

        register = Lutaml::Model::GlobalRegister.lookup(:default)
        register.register_global_type_substitution(from_type: from_class, to_type: to_class)
      end
      Lutaml::Model::GlobalContext.clear_caches
    rescue StandardError => e
      reason = "package #{name} import failed: #{e.class}: #{e.message.to_s.lines.first.to_s.strip}"
      load_cases(package).each do |entry|
        cases_by_id[entry.fetch("id")] = skipped_case(entry.fetch("id"), reason)
      end
      next
    end
    load_cases(package).each do |entry|
      cases_by_id[entry.fetch("id")] = run_case(entry, classes)
    end
  end
  revision = ENV["LUTAML_RUBY_REVISION"]
  revision = nil if revision.nil? || revision.empty?
  {
    "observation_schema" => OBSERVATION_SCHEMA,
    "schema_version" => 1,
    "runtime" => "ruby",
    "runtime_version" => RUBY_VERSION,
    "package" => "lutaml",
    "package_version" => Lutaml::Model::VERSION,
    "platform" => platform_info,
    "source_revision" => revision,
    "provenance" => {
      "kind" => "runner-replay",
      "path" => nil,
      "sha256" => nil,
    },
    "cases" => cases_by_id.keys.sort.map { |id| cases_by_id[id] },
  }
end

def parse_args(argv)
  options = { observations: nil, packages: [] }
  index = 0
  while index < argv.length
    argument = argv[index]
    case argument
    when "--observations"
      index += 1
      options[:observations] = argv[index]
    when "--packages"
      index += 1
      while index < argv.length && !argv[index].start_with?("--")
        options[:packages] << argv[index]
        index += 1
      end
      index -= 1
    else
      raise ArgumentError, "unknown argument: #{argument}"
    end
    index += 1
  end
  options
end

begin
  options = parse_args(ARGV)
  document = build_observation(options[:packages])
  text = "#{JSON.pretty_generate(document)}\n"
  if options[:observations]
    destination = File.expand_path(options[:observations])
    FileUtils.mkdir_p(File.dirname(destination))
    File.binwrite(destination, text)
    warn "replay: #{document['cases'].length} case(s) written to #{options[:observations]}"
  else
    puts text
  end
rescue StandardError => e
  warn "replay error: #{e.class}: #{e.message}"
  exit 1
end
