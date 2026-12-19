# frozen_string_literal: true

# A/B parity harness for the dependent corpora. Run once with AB_LANE=ruby and
# once with AB_LANE=native (with the lutaml-rs extension on the load path),
# then diff the JSON digest maps.

require "digest"
require "json"

corpus = ENV.fetch("AB_CORPUS")
repo = ENV.fetch("AB_REPO")
lane = ENV.fetch("AB_LANE")
Dir.chdir(repo)
$LOAD_PATH.unshift(File.expand_path("lib", repo))

require "lutaml/model"
if lane == "native"
  require "lutaml_rs"
  Lutaml::Model::Config.native_kv_lane = :native
else
  Lutaml::Model::Config.native_kv_lane = :ruby
end

def digest(text)
  Digest::SHA256.hexdigest(text)
end

results = {}

case corpus
when "xmi"
  require "xmi"
  {
    "ea251" => "spec/fixtures/ea-xmi-2.5.1.xmi",
    "medium" => "spec/fixtures/xmi-v2-4-2-default.xmi",
  }.each do |label, path|
    model = Xmi::Sparx::Root.parse_xml(File.read(path))
    results[label] = { class: model.class.name, sha256: digest(model.to_xml), bytes: model.to_xml.bytesize }
  end
when "sts"
  require "sts"
  {
    "feature_doc" => "spec/fixtures/iso_sts/feature_doc.xml",
    "tbx" => "spec/fixtures/tbx-nisosts-0.2.xml",
  }.each do |label, path|
    model = Sts::NisoSts::Standard.from_xml(File.read(path))
    results[label] = { class: model.class.name, sha256: digest(model.to_xml), bytes: model.to_xml.bytesize }
  end
when "mml"
  require "mml"
  {
    "simple" => "spec/fixtures/mml2-testsuite/testsuite/TortureTests/Complexity/simplePres.xml",
    "complex1" => "spec/fixtures/mml2-testsuite/testsuite/TortureTests/Complexity/complex1.xml",
  }.each do |label, path|
    model = Mml.parse(File.read(path))
    results[label] = { class: model.class.name, sha256: digest(model.to_xml), bytes: model.to_xml.bytesize }
  end
when "niso"
  require "niso/jats"
  {
    "bmj" => "spec/fixtures/bmj_sample.xml",
    "element_citation" => "spec/fixtures/element_citation.xml",
  }.each do |label, path|
    model = Niso::Jats::Article.from_xml(File.read(path))
    results[label] = { class: model.class.name, sha256: digest(model.to_xml), bytes: model.to_xml.bytesize }
  end
when "unitsml"
  require "unitsml"
  %w[unitsml(mm*s^-2) unitsml(degK) unitsml(kg*m^2*s^-2)].each_with_index do |expression, index|
    model = Unitsml::Parser.new(expression).parse
    xml = model.to_xml
    results["expr#{index}"] = { class: model.class.name, sha256: digest(xml), bytes: xml.bytesize }
  end
when "expressir"
  require "expressir"
  {
    "test_schema" => "spec/fixtures/test_schema.exp",
    "issue_786_b" => "spec/syntax/issue_786_b.exp",
  }.each do |label, path|
    model = Expressir::Express::Parser.from_file(path)
    yaml = model.to_yaml
    results[label] = { class: model.class.name, sha256: digest(yaml), bytes: yaml.bytesize }
  end
when "glossarist"
  require "glossarist"
  {
    "concept_v1" => "spec/fixtures/concept_collection_v1/concept-3.1.1.5.yaml",
  }.each do |label, path|
    model = Glossarist::Concept.from_yaml(File.read(path))
    yaml = model.to_yaml
    results[label] = { class: model.class.name, sha256: digest(yaml), bytes: yaml.bytesize }
  end
when "ammitto"
  require "ammitto/sources/eu"
  {
    "eu_data" => "spec/examples/eu-data/ammach-hud-34.yaml",
    "wb_data" => "spec/examples/wb-data/services-sa-259.yaml",
  }.each do |label, path|
    model = Ammitto::Sources::Eu::SanctionEntity.from_yaml(File.read(path))
    yaml = model.to_yaml
    results[label] = { class: model.class.name, sha256: digest(yaml), bytes: yaml.bytesize }
  end
else
  raise "unknown corpus #{corpus}"
end

info = {
  corpus: corpus,
  lane: lane,
  native_compatible: Lutaml::Native.plan_path_compatible?,
  engine_version: (Lutaml::Native.version rescue nil),
  results: results,
}
puts JSON.generate(info)
