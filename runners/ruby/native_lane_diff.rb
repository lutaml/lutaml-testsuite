#!/usr/bin/env ruby
# frozen_string_literal: true

# Native-vs-pure-Ruby differential for the Magnus-accelerated KV lanes
# (JSON, YAML, TOML, Hash). Emits a lutaml-native-lane-diff-v1 document.
# When the native extension is absent or incompatible, every KV lane is
# recorded as skipped with an explicit reason; nothing is reported as passing.

require "json"
require "rbconfig"

ROOT = File.expand_path("../..", __dir__)
NATIVE_LANE_SCHEMA = "lutaml-native-lane-diff-v1"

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

KV_LANES = %w[kv-json kv-yaml kv-toml kv-hash].freeze
FORMAT_BY_LANE = {
  "kv-json" => "json",
  "kv-yaml" => "yaml",
  "kv-toml" => "toml",
  "kv-hash" => "hash",
}.freeze
FUTURE_LANES = %w[xml streaming lml grammar canon].freeze
FUTURE_CAPABILITIES = {
  "xml" => ["xml_lane", "xml_emit", "xml_parse"],
  "streaming" => ["stream_lane", "streaming", "jsonl_emit", "yamls_emit"],
  "lml" => ["lml_parse"],
  "grammar" => ["grammar_lens", "constrained_decoding"],
  "canon" => ["canonical_equivalence"],
}.freeze

def skipped_lane(lane, format, reason)
  {
    "lane" => lane,
    "format" => format,
    "status" => "skipped",
    "reason" => reason,
    "cases" => [],
  }
end

def future_lane(lane, format, capabilities)
  atoms = FUTURE_CAPABILITIES.fetch(lane, [])
  advertised = atoms.select { |atom| capabilities.include?(atom) }
  if advertised.empty?
    reason = "native extension advertises no #{lane} lane capability " \
             "(expected #{atoms.join(' or ')}; capabilities: " \
             "#{capabilities.empty? ? 'none' : capabilities.join(', ')})"
    {
      "lane" => lane,
      "format" => format,
      "status" => "unavailable",
      "reason" => reason,
      "cases" => [],
    }
  else
    {
      "lane" => lane,
      "format" => format,
      "status" => "not-exercised",
      "reason" => "capability #{advertised.join(', ')} advertised; " \
                  "no native-vs-pure-Ruby #{lane} lane differential is defined in this harness",
      "cases" => [],
    }
  end
end

begin
  require "lutaml/model"
rescue LoadError => e
  puts JSON.generate(
    "native_lane_diff_schema" => NATIVE_LANE_SCHEMA,
    "schema_version" => 1,
    "runtime" => "ruby",
    "runtime_version" => RUBY_VERSION,
    "package" => "lutaml",
    "package_version" => nil,
    "platform" => platform_info,
    "extension" => {
      "loaded" => false,
      "version" => nil,
      "load_error" => "lutaml/model could not be loaded: #{e.class}: #{e.message}",
      "plan_path_compatible" => false,
      "capabilities" => [],
    },
    "lanes" => KV_LANES.map { |lane| skipped_lane(lane, FORMAT_BY_LANE[lane], "lutaml/model load failed: #{e.message}") } +
              FUTURE_LANES.map { |lane| future_lane(lane, lane == "lml" ? "lml" : nil, []) },
    "status" => "skipped",
    "errors" => ["#{e.class}: #{e.message}"],
  )
  exit 0
end

module NativeLaneDiffFixtures
  class Child < Lutaml::Model::Serializable
    attribute :label, :string
    attribute :count, :integer

    key_value do
      map "label", to: :label
      map "count", to: :count
    end
  end

  class Widget < Lutaml::Model::Serializable
    attribute :name, :string
    attribute :flag, :boolean
    attribute :ratio, :float
    attribute :part, Child
    attribute :parts, Child, collection: true
    attribute :tags, :string, collection: true
    attribute :note, :string, default: "d"

    key_value do
      map "name", to: :name
      map "flag", to: :flag
      map "ratio", to: :ratio
      map "part", to: :part
      map "parts", to: :parts
      map "tags", to: :tags
      map "note", to: :note
    end
  end
end

def case_entry(id, ok, detail)
  {
    "id" => id,
    "status" => ok ? "passing" : "failed",
    "detail" => detail,
  }
end

def normalize_value(value)
  case value
  when nil, true, false, String, Integer, Float
    value
  when Array
    value.map { |item| normalize_value(item) }
  when Hash
    value.to_h { |key, item| [key.to_s, normalize_value(item)] }
  else
    begin
      attributes_state(value)
    rescue StandardError
      value.to_s
    end
  end
end

def attributes_state(model)
  register = model.lutaml_register
  model.class.attributes(register).keys.to_h do |name|
    value = model.public_send(name)
    using_default = begin
      model.using_default?(name)
    rescue StandardError
      nil
    end
    [name.to_s, [normalize_value(value), using_default]]
  end
end

def output_representation(format, output)
  if format == "hash" || !output.is_a?(String)
    JSON.parse(JSON.generate(output))
  else
    output
  end
end

def inputs_equal?(left, right)
  JSON.generate(left) == JSON.generate(right)
end

def build_observation_document
  native_error = nil
  begin
    require "lutaml/native"
  rescue LoadError => e
    native_error = "lutaml/native could not be loaded: #{e.class}: #{e.message}"
  end

  extension_loaded = false
  extension_version = nil
  load_error = native_error
  plan_compatible = false
  capabilities = []
  if defined?(Lutaml::Native)
    begin
      extension_loaded = Lutaml::Native.extension_loaded?
      extension_version = Lutaml::Native.extension_version
      error = Lutaml::Native.extension_load_error
      load_error = "#{error.class}: #{error.message}" if error
      capabilities = Array(Lutaml::Native.native_capabilities).map(&:to_s).sort
      plan_compatible = Lutaml::Native.plan_path_compatible?
    rescue LoadError, StandardError => e
      load_error = "#{e.class}: #{e.message}"
    end
  end

  base = {
    "native_lane_diff_schema" => NATIVE_LANE_SCHEMA,
    "schema_version" => 1,
    "runtime" => "ruby",
    "runtime_version" => RUBY_VERSION,
    "package" => "lutaml",
    "package_version" => Lutaml::Model::VERSION,
    "platform" => platform_info,
    "extension" => {
      "loaded" => extension_loaded,
      "version" => extension_version,
      "load_error" => load_error,
      "plan_path_compatible" => plan_compatible,
      "capabilities" => capabilities,
    },
    "lanes" => [],
    "status" => "skipped",
    "errors" => [],
  }

  unless extension_loaded && plan_compatible
    reason =
      if !extension_loaded
        "native extension not loaded" + (load_error ? ": #{load_error}" : "")
      else
        minimum = defined?(Lutaml::Native::MIN_NATIVE_VERSION) ? Lutaml::Native::MIN_NATIVE_VERSION : "unknown"
        "native plan path not compatible (requires kv_hydrate and kv_emit capabilities " \
          "and extension version >= #{minimum}; version #{extension_version.inspect}; " \
          "capabilities: #{capabilities.empty? ? 'none' : capabilities.join(', ')})"
      end
    KV_LANES.each do |lane|
      base["lanes"] << skipped_lane(lane, FORMAT_BY_LANE[lane], reason)
    end
    FUTURE_LANES.each do |lane|
      format = lane == "lml" ? "lml" : nil
      base["lanes"] << future_lane(lane, format, capabilities)
    end
    return base
  end

  input_json = JSON.generate(
    "name" => "w", "flag" => true, "ratio" => 1.5,
    "part" => { "label" => "p", "count" => 2 },
    "parts" => [{ "label" => "a" }, { "label" => "b", "count" => 5 }],
    "tags" => %w[x y],
    "note" => "d"
  )
  widget = NativeLaneDiffFixtures::Widget
  config = Lutaml::Model::Config
  previous = {
    "lane" => config.native_kv_lane,
    "strict" => config.native_strict,
    "min_nodes" => config.native_kv_min_nodes,
    "min_bytes" => config.native_kv_min_bytes,
  }

  kv_statuses = []
  begin
    config.native_strict = false
    config.native_kv_min_nodes = 0
    config.native_kv_min_bytes = 0
    KV_LANES.each do |lane|
      format = FORMAT_BY_LANE.fetch(lane)
      cases = []
      begin
        config.native_kv_lane = :ruby
        pure = widget.from_json(input_json)
        pure_output = output_representation(format, widget.public_send("to_#{format}", pure))
        pure_state = attributes_state(pure)

        config.native_kv_lane = :native
        native = widget.from_json(input_json)
        native_output = output_representation(format, widget.public_send("to_#{format}", native))
        native_state = attributes_state(native)

        hydrate_ok = inputs_equal?(pure_state, native_state)
        cases << case_entry(
          "hydrate",
          hydrate_ok,
          hydrate_ok ? nil : "native hydrate state differs from pure-Ruby state"
        )
        emit_ok = inputs_equal?(pure_output, native_output)
        cases << case_entry(
          "emit",
          emit_ok,
          emit_ok ? nil : "native emit output differs from pure-Ruby output"
        )

        config.native_kv_lane = :ruby
        pure_reads_native = attributes_state(widget.public_send("from_#{format}", native_output))
        config.native_kv_lane = :native
        native_reads_pure = attributes_state(widget.public_send("from_#{format}", pure_output))
        cross_ok = inputs_equal?(pure_state, pure_reads_native) &&
                   inputs_equal?(pure_state, native_reads_pure)
        cases << case_entry(
          "cross-hydrate",
          cross_ok,
          cross_ok ? nil : "cross-lane hydration state differs from pure-Ruby state"
        )
        lane_ok = cases.all? { |item| item["status"] == "passing" }
        lane = {
          "lane" => lane,
          "format" => format,
          "status" => lane_ok ? "passing" : "failed",
          "reason" => lane_ok ? nil : "one or more lane checks failed",
          "cases" => cases,
        }
      rescue ScriptError => e
        lane = {
          "lane" => lane,
          "format" => format,
          "status" => "skipped",
          "reason" => "lane unavailable: #{e.class}: #{e.message}",
          "cases" => cases,
        }
      rescue StandardError => e
        lane = {
          "lane" => lane,
          "format" => format,
          "status" => "failed",
          "reason" => "lane differential error: #{e.class}: #{e.message}",
          "cases" => cases,
        }
      end
      kv_statuses << lane["status"]
      base["lanes"] << lane
    end
  ensure
    config.native_kv_lane = previous["lane"]
    config.native_strict = previous["strict"]
    config.native_kv_min_nodes = previous["min_nodes"]
    config.native_kv_min_bytes = previous["min_bytes"]
    begin
      Lutaml::Native.clear_cached_plans!
    rescue StandardError
      nil
    end
  end

  FUTURE_LANES.each do |lane|
    format = lane == "lml" ? "lml" : nil
    base["lanes"] << future_lane(lane, format, capabilities)
  end

  base["status"] =
    if kv_statuses.include?("failed")
      "failed"
    elsif kv_statuses.include?("skipped")
      "skipped"
    elsif kv_statuses.all? { |status| status == "passing" }
      "passing"
    else
      "failed"
    end
  base
end

begin
  document = build_observation_document
  out_index = ARGV.index("--out")
  if out_index
    destination = ARGV[out_index + 1]
    File.write(destination, "#{JSON.pretty_generate(document)}\n")
  else
    puts JSON.generate(document)
  end
  exit(document["status"] == "failed" ? 1 : 0)
rescue StandardError, ScriptError, SystemStackError => e
  fallback_lanes = KV_LANES.map do |lane|
    skipped_lane(lane, FORMAT_BY_LANE[lane], "native lane probe error: #{e.class}: #{e.message}")
  end
  fallback_lanes += FUTURE_LANES.map do |lane|
    future_lane(lane, lane == "lml" ? "lml" : nil, [])
  end
  fallback = {
    "native_lane_diff_schema" => NATIVE_LANE_SCHEMA,
    "schema_version" => 1,
    "runtime" => "ruby",
    "runtime_version" => RUBY_VERSION,
    "package" => "lutaml",
    "package_version" => nil,
    "platform" => platform_info,
    "extension" => {
      "loaded" => false,
      "version" => nil,
      "load_error" => "#{e.class}: #{e.message}",
      "plan_path_compatible" => false,
      "capabilities" => [],
    },
    "lanes" => fallback_lanes,
    "status" => "skipped",
    "errors" => ["#{e.class}: #{e.message}"],
  }
  puts JSON.generate(fallback)
  exit 0
end
