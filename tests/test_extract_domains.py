import json

import pytest

from phishing_domain_detection import cli, extract_domains, observations
from phishing_domain_detection.cli import PipelineError

RECORDS = [
    {"id": 1, "name_value": "www.tiffany.com"},
    {"id": 2, "name_value": "a.wazizu.com\nSee www.rapidssl.com/resources/cps (c)12"},
    {"id": 3, "name_value": "Go to https://www.thawte.com/repository/index.html\nWWW.PATH2USA.COM"},
    {"id": 4},
]


def test_reduces_names_to_registrable_domain():
    domains = extract_domains.extract_domains(RECORDS)
    assert "tiffany.com" in domains
    assert "wazizu.com" in domains


def test_skips_noise_lines():
    domains = extract_domains.extract_domains(RECORDS)
    assert "rapidssl.com" not in domains
    assert "thawte.com" not in domains


def test_lowercases_input():
    domains = extract_domains.extract_domains(RECORDS)
    assert "path2usa.com" in domains
    assert "WWW.PATH2USA.COM" not in domains


def test_handles_empty_input():
    assert extract_domains.extract_domains([]) == set()
    assert "wazizu.com" in extract_domains.extract_domains(RECORDS)


def test_recovers_wildcard_certificates():
    """crt.sh reports wildcards as *.example.com; the apex is what matters."""
    domains = extract_domains.extract_domains([{"name_value": "*.bank.com"}])
    assert domains == {"bank.com"}


def test_recovers_wildcard_names_hidden_in_a_multiline_field():
    records = [{"name_value": "noise here\n*.wildcard.test\nother"}]
    assert extract_domains.extract_domains(records) == {"wildcard.test"}


def test_keeps_the_registrable_domain_of_multi_part_suffixes():
    """The last-two-labels rule used to turn these into bare suffixes."""
    domains = extract_domains.extract_domains(
        [{"name_value": "www.seat.com.au\nshop.com.au\nmascus.com.cn"}]
    )
    assert domains == {"seat.com.au", "shop.com.au", "mascus.com.cn"}


def test_never_emits_a_bare_public_suffix():
    records = [{"name_value": "x.com.au\ny.com.br\nz.co.uk"}]
    domains = extract_domains.extract_domains(records)
    assert "com.au" not in domains
    assert "com.br" not in domains
    assert "co.uk" not in domains


def test_never_emits_a_formula_shaped_domain():
    records = [{"name_value": "=1+1.com\n@sum(1+1).x\n-2+3.com"}]
    assert extract_domains.extract_domains(records) == set()


def test_skips_records_that_are_not_objects():
    assert extract_domains.extract_domains(["a string", 42, None]) == set()


def test_skips_records_without_a_usable_name_value():
    assert extract_domains.extract_domains([{"name_value": None}, {"other": 1}]) == set()


def test_load_records_reads_a_json_array(tmp_path):
    path = tmp_path / "crtsh_raw.json"
    path.write_text(json.dumps(RECORDS), encoding="utf-8")
    assert extract_domains.load_records(path) == RECORDS


def test_load_records_rejects_invalid_json(tmp_path):
    path = tmp_path / "crtsh_raw.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(PipelineError, match="invalid JSON"):
        extract_domains.load_records(path)


def test_load_records_rejects_a_non_array_payload(tmp_path):
    """crt.sh returns an error object when rate limiting; iterating it would yield keys."""
    path = tmp_path / "crtsh_raw.json"
    path.write_text(json.dumps({"error": "rate limited"}), encoding="utf-8")
    with pytest.raises(PipelineError, match="expected a JSON array"):
        extract_domains.load_records(path)


def test_save_domains_is_sorted_and_round_trips(tmp_path):
    path = tmp_path / "domains_raw.txt"
    extract_domains.save_domains(path, {"b.com", "a.com", "c.com"})
    assert path.read_text(encoding="utf-8") == "a.com\nb.com\nc.com\n"


def test_main_succeeds(tmp_path):
    (tmp_path / "crtsh_raw.json").write_text(json.dumps(RECORDS), encoding="utf-8")
    assert extract_domains.main(["--data-dir", str(tmp_path)]) == 0
    assert "tiffany.com" in (tmp_path / "domains_raw.txt").read_text(encoding="utf-8")


def test_main_reports_a_missing_input(tmp_path):
    assert extract_domains.main(["--data-dir", str(tmp_path)]) == 1


def test_main_reports_a_bad_payload_without_a_traceback(tmp_path, capsys):
    """A user error must be one log line, not a stack trace.

    Asserted on stderr rather than caplog: config_logging(force=True) replaces the
    root handlers, which is exactly what would swallow caplog's own handler.
    """
    (tmp_path / "crtsh_raw.json").write_text("{}", encoding="utf-8")
    assert extract_domains.main(["--data-dir", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert "expected a JSON array" in captured.err
    assert "Traceback" not in captured.err


def test_main_writes_the_additive_observation_tables_by_default(tmp_path):
    (tmp_path / "crtsh_raw.json").write_text(json.dumps(RECORDS), encoding="utf-8")
    assert extract_domains.main(["--data-dir", str(tmp_path)]) == 0
    assert (tmp_path / "certificates.csv").is_file()
    assert (tmp_path / "observations.csv").is_file()
    assert (tmp_path / "certificates.csv").read_text(encoding="utf-8").splitlines()[0] == (
        ",".join(observations.CERTIFICATE_FIELDS)
    )


def test_main_accepts_collected_at_and_custom_observation_paths(tmp_path):
    (tmp_path / "crtsh_raw.json").write_text(json.dumps(RECORDS), encoding="utf-8")
    certificates = tmp_path / "certs.csv"
    rows = tmp_path / "hosts.csv"
    assert (
        extract_domains.main(
            [
                "--data-dir",
                str(tmp_path),
                "--certificates-output",
                str(certificates),
                "--observations-output",
                str(rows),
                "--collected-at",
                "2026-12-12T10:00:00Z",
            ]
        )
        == 0
    )
    loaded = observations.load_observation_tables(certificates, rows)
    assert {certificate.collected_at for certificate in loaded[0]} == {"2026-12-12T10:00:00Z"}


def test_main_rejects_a_naive_collected_at(tmp_path, capsys):
    (tmp_path / "crtsh_raw.json").write_text(json.dumps(RECORDS), encoding="utf-8")
    assert (
        extract_domains.main(["--data-dir", str(tmp_path), "--collected-at", "2026-12-12T10:00:00"])
        == 1
    )
    assert "timezone" in capsys.readouterr().err


def test_load_records_from_bytes_does_not_reserialize_the_dump(tmp_path):
    raw = b'[ {"id": 1, "name_value": "example.com"} ]'
    path = tmp_path / "crtsh_raw.json"
    assert extract_domains.load_records_from_bytes(raw, path) == [
        {"id": 1, "name_value": "example.com"}
    ]


def test_load_records_turns_too_deep_json_into_a_pipeline_error(tmp_path):
    path = tmp_path / "crtsh_raw.json"
    path.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    with pytest.raises(PipelineError, match="invalid JSON"):
        extract_domains.load_records(path)


def test_load_records_rejects_an_oversized_dump(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MAX_INPUT_BYTES", 16)
    path = tmp_path / "crtsh_raw.json"
    path.write_text(json.dumps(RECORDS), encoding="utf-8")
    with pytest.raises(PipelineError, match="16-byte input limit"):
        extract_domains.load_records(path)


def test_load_records_accepts_a_dump_exactly_at_the_limit(tmp_path, monkeypatch):
    payload = json.dumps(RECORDS).encode("utf-8")
    monkeypatch.setattr(cli, "MAX_INPUT_BYTES", len(payload))
    path = tmp_path / "crtsh_raw.json"
    path.write_bytes(payload)
    assert extract_domains.load_records(path) == RECORDS


def test_read_observation_tables_rejects_an_oversized_dump(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MAX_INPUT_BYTES", 16)
    path = tmp_path / "crtsh_raw.json"
    path.write_bytes(json.dumps(RECORDS).encode("utf-8"))
    with pytest.raises(PipelineError, match="16-byte input limit"):
        extract_domains.read_observation_tables(path)


def test_main_writes_nothing_when_the_dump_is_oversized(tmp_path, monkeypatch):
    """Fail before any evidence file is created, not with a partial output set."""
    monkeypatch.setattr(cli, "MAX_INPUT_BYTES", 16)
    (tmp_path / "crtsh_raw.json").write_text(json.dumps(RECORDS), encoding="utf-8")
    assert extract_domains.main(["--data-dir", str(tmp_path)]) == 1
    for name in ("domains_raw.txt", "certificates.csv", "observations.csv"):
        assert not (tmp_path / name).exists()
    assert not (tmp_path / "certificates.csv.lock").exists()
