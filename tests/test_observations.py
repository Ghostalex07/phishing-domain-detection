"""Unit 1/2: additive certificate and hostname observation tables."""

import csv
import json
import os

import pytest
from conftest import OUTPUT_FILES, assert_output_invariant

from phishing_domain_detection import cli, extract_domains, observations, pipeline
from phishing_domain_detection.cli import PipelineError


def _collection_id(raw=b'[{"id": 1}]'):
    return observations.collection_id(raw)


def _certificate(**overrides):
    values = {
        "collection_id": _collection_id(),
        "certificate_id": 42,
        "common_name": "example.com",
        "issuer_ca_id": 7,
        "issuer_name": "Example CA",
        "not_before": "2013-01-01T00:00:00",
        "not_after": "2014-01-01T00:00:00",
        "entry_timestamp": "2013-03-26T00:00:00.000",
        "source": observations.SOURCE_CRTSH,
        "collected_at": "",
    }
    values.update(overrides)
    return observations.Certificate(**values)


def _observation(**overrides):
    values = {
        "collection_id": _collection_id(),
        "certificate_id": 42,
        "hostname_raw": "www.example.com",
        "hostname_normalized": "www.example.com",
        "registrable_domain": "example.com",
    }
    values.update(overrides)
    return observations.Observation(**values)


def _record(**overrides):
    values = {
        "id": 42,
        "common_name": "example.com",
        "issuer_ca_id": 7,
        "issuer_name": "Example CA",
        "not_before": "2013-01-01T00:00:00",
        "not_after": "2014-01-01T00:00:00",
        "entry_timestamp": "2013-03-26T00:00:00.000",
        "name_value": "example.com\nwww.example.com",
    }
    values.update(overrides)
    return values


def _write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)


def test_schema_order_is_explicit_and_stable():
    assert observations.CERTIFICATE_FIELDS == (
        "collection_id",
        "certificate_id",
        "common_name",
        "issuer_ca_id",
        "issuer_name",
        "not_before",
        "not_after",
        "entry_timestamp",
        "source",
        "collected_at",
    )
    assert observations.OBSERVATION_FIELDS == (
        "collection_id",
        "certificate_id",
        "hostname_raw",
        "hostname_normalized",
        "registrable_domain",
    )


def test_collection_id_is_deterministic_and_distinguishes_collections():
    raw = b'[{"id": 1}]'
    first = observations.collection_id(raw)
    assert first == observations.collection_id(raw)
    assert first != observations.collection_id(b'[{"id": 2}]')
    assert first != observations.collection_id(raw, "2013-03-26T00:00:00+00:00")
    assert first == observations.collection_id(raw, "")


def test_collection_id_hashes_the_original_bytes_not_a_reserialization():
    spaced = b'[ {"id": 1} ]'
    compact = b'[{"id":1}]'
    assert json.loads(spaced) == json.loads(compact)
    assert observations.collection_id(spaced) != observations.collection_id(compact)


def test_collection_id_rejects_a_naive_collected_at():
    with pytest.raises(PipelineError, match="timezone"):
        observations.collection_id(b"[]", "2013-03-26T00:00:00")


def test_collection_id_accepts_an_aware_collected_at():
    value = "2013-03-26T00:00:00Z"
    assert observations.validate_collected_at(value) is not None
    assert len(observations.collection_id(b"[]", value)) == 64


def test_builds_one_certificate_and_one_observation_per_host():
    certificates, rows = extract_domains.build_observation_tables([_record()], _collection_id())
    assert len(certificates) == 1
    assert len(rows) == 2
    certificate = certificates[0]
    assert certificate.certificate_id == 42
    assert certificate.common_name == "example.com"
    assert certificate.issuer_ca_id == 7
    assert certificate.issuer_name == "Example CA"
    assert [row.hostname_normalized for row in rows] == ["example.com", "www.example.com"]
    assert {row.certificate_id for row in rows} == {42}
    assert {row.collection_id for row in rows} == {_collection_id()}


def test_wildcard_raw_is_preserved_and_normalized_to_the_apex():
    certificates, rows = extract_domains.build_observation_tables(
        [_record(name_value="*.Example.COM")], _collection_id()
    )
    assert len(certificates) == 1
    assert rows[0].hostname_raw == "*.Example.COM"
    assert rows[0].hostname_normalized == "example.com"
    assert rows[0].registrable_domain == "example.com"


def test_unicode_and_trailing_dot_are_normalized_but_raw_is_preserved():
    _, rows = extract_domains.build_observation_tables(
        [_record(name_value="BÜCHER.Example.")], _collection_id()
    )
    assert rows[0].hostname_raw == "BÜCHER.Example."
    assert rows[0].hostname_normalized == "xn--bcher-kva.example"
    assert rows[0].registrable_domain == "xn--bcher-kva.example"


def test_invalid_san_lines_are_omitted_but_the_certificate_survives():
    certificates, rows = extract_domains.build_observation_tables(
        [_record(name_value="See www.rapidssl.com/resources/cps\nowner@example.com")],
        _collection_id(),
    )
    assert len(certificates) == 1
    assert rows == []


def test_common_name_is_preserved_but_never_invented_as_an_observation():
    certificates, rows = extract_domains.build_observation_tables(
        [_record(common_name="cn-only.example", name_value="owner@example.com")],
        _collection_id(),
    )
    assert certificates[0].common_name == "cn-only.example"
    assert rows == []


def test_duplicate_san_lines_collapse_to_one_observation():
    _, rows = extract_domains.build_observation_tables(
        [_record(name_value="example.com\nEXAMPLE.com")], _collection_id()
    )
    assert len(rows) == 1
    assert rows[0].hostname_raw == "example.com"
    assert rows[0].hostname_normalized == "example.com"


def test_same_hostname_in_two_certificates_produces_two_observations():
    records = [
        _record(id=1, name_value="example.com"),
        _record(id=2, name_value="example.com"),
    ]
    certificates, rows = extract_domains.build_observation_tables(records, _collection_id())
    assert [certificate.certificate_id for certificate in certificates] == [1, 2]
    assert [row.certificate_id for row in rows] == [1, 2]


def test_certificate_with_no_san_survives_without_observations():
    certificates, rows = extract_domains.build_observation_tables(
        [_record(name_value="")], _collection_id()
    )
    assert len(certificates) == 1
    assert rows == []


def test_a_valid_hostname_without_a_registrable_domain_is_not_an_observation():
    certificates, rows = extract_domains.build_observation_tables(
        [_record(name_value="co.uk")], _collection_id()
    )
    assert len(certificates) == 1
    assert rows == []


def test_missing_optional_fields_are_preserved_as_empty_values():
    certificates, _ = extract_domains.build_observation_tables(
        [{"id": 1, "name_value": "example.com"}], _collection_id()
    )
    certificate = certificates[0]
    assert certificate.common_name == ""
    assert certificate.issuer_ca_id is None
    assert certificate.issuer_name == ""
    assert certificate.not_before == ""
    assert certificate.not_after == ""
    assert certificate.entry_timestamp == ""
    assert certificate.collected_at == ""


def test_a_record_without_an_id_is_rejected_not_silently_dropped():
    with pytest.raises(PipelineError, match="certificate id"):
        extract_domains.build_observation_tables([{"name_value": "example.com"}], _collection_id())


def test_a_non_object_record_is_rejected_not_silently_dropped():
    with pytest.raises(PipelineError, match="record 1"):
        extract_domains.build_observation_tables(["not a record"], _collection_id())


def test_a_non_string_name_value_is_rejected_not_silently_dropped():
    with pytest.raises(PipelineError, match="name_value"):
        extract_domains.build_observation_tables([_record(name_value=123)], _collection_id())


def test_bad_source_timestamps_are_rejected():
    with pytest.raises(PipelineError, match="not_before"):
        extract_domains.build_observation_tables(
            [_record(not_before="not-a-date")], _collection_id()
        )


def test_entry_timestamp_is_not_confused_with_validity_or_collection():
    certificates, _ = extract_domains.build_observation_tables(
        [_record(entry_timestamp="2015-01-01T00:00:00")], _collection_id()
    )
    certificate = certificates[0]
    assert certificate.entry_timestamp == "2015-01-01T00:00:00"
    assert certificate.not_after == "2014-01-01T00:00:00"
    assert certificate.collected_at == ""


def test_validity_start_must_not_be_after_validity_end():
    with pytest.raises(PipelineError, match="validity"):
        observations.validate_certificate(
            _certificate(
                not_before="2014-01-01T00:00:00",
                not_after="2013-01-01T00:00:00",
            )
        )


def test_observations_must_reference_an_existing_certificate():
    certificates = [_certificate()]
    rows = [_observation(certificate_id=99)]
    with pytest.raises(PipelineError, match="unknown certificate"):
        observations.validate_references(certificates, rows)


def test_duplicate_certificate_keys_are_rejected():
    with pytest.raises(PipelineError, match="duplicate certificate"):
        observations.validate_certificates([_certificate(), _certificate()])


def test_duplicate_observation_keys_are_rejected():
    with pytest.raises(PipelineError, match="duplicate observation"):
        observations.validate_observations([_observation(), _observation()])


def test_reader_rejects_a_mismatched_normalized_hostname(tmp_path):
    path = tmp_path / "observations.csv"
    observations.save_observations(path, [_observation()])
    text = path.read_text(encoding="utf-8").replace(
        "www.example.com,www.example.com,example.com",
        "www.example.com,other.com,example.com",
    )
    path.write_text(text, encoding="utf-8")
    with pytest.raises(PipelineError, match="hostname_normalized"):
        observations.load_observations(path)


def test_reader_rejects_an_observation_for_a_missing_certificate(tmp_path):
    cert_path = tmp_path / "certificates.csv"
    obs_path = tmp_path / "observations.csv"
    observations.save_certificates(cert_path, [_certificate()])
    observations.save_observations(obs_path, [_observation(certificate_id=99)])
    with pytest.raises(PipelineError, match="unknown certificate"):
        observations.load_observation_tables(cert_path, obs_path)


def test_reader_rejects_a_bad_header(tmp_path):
    path = tmp_path / "certificates.csv"
    _write_csv(path, ("collection_id",), [(_collection_id(),)])
    with pytest.raises(PipelineError, match="missing CSV column"):
        observations.load_certificates(path)


def test_reader_rejects_a_non_integer_certificate_id(tmp_path):
    path = tmp_path / "certificates.csv"
    _write_csv(
        path,
        observations.CERTIFICATE_FIELDS,
        [(_collection_id(), "not-an-int", "", "", "", "", "", "", "crt.sh", "")],
    )
    with pytest.raises(PipelineError, match="certificate_id"):
        observations.load_certificates(path)


def test_reader_rejects_a_formula_in_certificate_metadata(tmp_path):
    path = tmp_path / "certificates.csv"
    _write_csv(
        path,
        observations.CERTIFICATE_FIELDS,
        [(_collection_id(), 1, "=cmd", 1, "CA", "", "", "", "crt.sh", "")],
    )
    with pytest.raises(PipelineError, match="common_name"):
        observations.load_certificates(path)


def test_writer_escapes_formulas_in_certificate_metadata(tmp_path):
    path = tmp_path / "certificates.csv"
    original = _certificate(common_name="=cmd", issuer_name="@sum")
    observations.save_certificates(path, [original])
    loaded = observations.load_certificates(path)
    assert loaded[0].common_name == "'=cmd"
    assert loaded[0].issuer_name == "'@sum"


def test_writer_removes_newlines_from_certificate_metadata(tmp_path):
    path = tmp_path / "certificates.csv"
    observations.save_certificates(
        path, [_certificate(common_name="line one\nline two", issuer_name="CA\r\n")]
    )
    loaded = observations.load_certificates(path)
    assert loaded[0].common_name == "line oneline two"
    assert loaded[0].issuer_name == "CA"


def test_reader_rejects_a_control_character_in_certificate_metadata(tmp_path):
    path = tmp_path / "certificates.csv"
    _write_csv(
        path,
        observations.CERTIFICATE_FIELDS,
        [(_collection_id(), 1, "a\x00b", 1, "CA", "", "", "", "crt.sh", "")],
    )
    with pytest.raises(PipelineError, match="common_name"):
        observations.load_certificates(path)


def test_save_and_load_round_trip_is_deterministic(tmp_path):
    cert_path = tmp_path / "certificates.csv"
    obs_path = tmp_path / "observations.csv"
    certificates = [_certificate(certificate_id=2), _certificate(certificate_id=1)]
    rows = [
        _observation(certificate_id=2),
        _observation(
            certificate_id=1, hostname_raw="a.example.com", hostname_normalized="a.example.com"
        ),
    ]
    observations.save_observation_tables(cert_path, obs_path, certificates, rows)
    assert observations.load_observation_tables(cert_path, obs_path) == (
        sorted(certificates, key=lambda row: row.certificate_id),
        sorted(rows, key=lambda row: (row.certificate_id, row.hostname_normalized)),
    )
    first = cert_path.read_bytes(), obs_path.read_bytes()
    observations.save_observation_tables(
        cert_path, obs_path, list(reversed(certificates)), list(reversed(rows))
    )
    assert (cert_path.read_bytes(), obs_path.read_bytes()) == first


def test_empty_collected_at_is_written_and_kept_empty(tmp_path):
    path = tmp_path / "certificates.csv"
    observations.save_certificates(path, [_certificate(collected_at="")])
    assert observations.load_certificates(path)[0].collected_at == ""


def test_read_observation_tables_uses_the_raw_file_bytes(tmp_path):
    raw = b'[ {"id": 1, "name_value": "example.com"} ]'
    path = tmp_path / "crtsh_raw.json"
    path.write_bytes(raw)
    certificates, rows = extract_domains.read_observation_tables(path)
    assert certificates[0].collection_id == observations.collection_id(raw)
    assert rows[0].hostname_normalized == "example.com"


def test_collection_id_from_path_rejects_an_oversized_dump(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MAX_INPUT_BYTES", 4)
    path = tmp_path / "crtsh_raw.json"
    path.write_bytes(b"12345")
    with pytest.raises(PipelineError, match="4-byte input limit"):
        observations.collection_id_from_path(path)


def test_new_extraction_does_not_change_any_existing_output(tmp_path):
    raw = json.dumps([_record()]).encode("utf-8")
    (tmp_path / "crtsh_raw.json").write_bytes(raw)
    pipeline.run_pipeline(tmp_path)
    before = {name: (tmp_path / name).read_bytes() for name in OUTPUT_FILES}

    certificates, rows = extract_domains.read_observation_tables(tmp_path / "crtsh_raw.json")
    observations.save_observation_tables(
        tmp_path / "certificates.csv", tmp_path / "observations.csv", certificates, rows
    )

    after = {name: (tmp_path / name).read_bytes() for name in OUTPUT_FILES}
    assert after == before
    assert (tmp_path / "certificates.csv").is_file()
    assert (tmp_path / "observations.csv").is_file()
    assert_output_invariant(tmp_path / "certificates.csv")
    assert_output_invariant(tmp_path / "observations.csv")


def _collection(cid, collected_at="", certificate_id=1, host="www.example.com"):
    certificate = _certificate(
        collection_id=cid, certificate_id=certificate_id, collected_at=collected_at
    )
    observation = observations.Observation(
        collection_id=cid,
        certificate_id=certificate_id,
        hostname_raw=host,
        hostname_normalized=host,
        registrable_domain="example.com",
    )
    return [certificate], [observation]


def test_persisting_the_same_collection_twice_is_idempotent(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    certs, rows = _collection(_collection_id(b"one"))
    observations.persist_observation_tables(cert_path, obs_path, certs, rows)
    first = cert_path.read_bytes(), obs_path.read_bytes()
    observations.persist_observation_tables(cert_path, obs_path, certs, rows)
    assert (cert_path.read_bytes(), obs_path.read_bytes()) == first
    assert len(observations.load_certificates(cert_path)) == 1


def test_default_mode_appends_a_new_collection(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    one = _collection(_collection_id(b"one"))
    two = _collection(_collection_id(b"two"), certificate_id=2, host="api.example.com")
    observations.persist_observation_tables(cert_path, obs_path, *one)
    observations.persist_observation_tables(cert_path, obs_path, *two)
    certificates, rows = observations.load_observation_tables(cert_path, obs_path)
    assert {certificate.collection_id for certificate in certificates} == {
        _collection_id(b"one"),
        _collection_id(b"two"),
    }
    assert len(rows) == 2


def test_replace_mode_discards_existing_collections(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    observations.persist_observation_tables(
        cert_path, obs_path, *_collection(_collection_id(b"one"))
    )
    observations.persist_observation_tables(
        cert_path,
        obs_path,
        *_collection(_collection_id(b"two")),
        mode="replace",
    )
    certificates, _ = observations.load_observation_tables(cert_path, obs_path)
    assert [certificate.collection_id for certificate in certificates] == [_collection_id(b"two")]


def test_retention_keeps_the_newest_collections(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    first = _collection(
        _collection_id(b"one"), collected_at="2026-12-10T00:00:00+00:00", certificate_id=1
    )
    second = _collection(
        _collection_id(b"two"), collected_at="2026-12-11T00:00:00+00:00", certificate_id=2
    )
    third = _collection(
        _collection_id(b"three"), collected_at="2026-12-12T00:00:00+00:00", certificate_id=3
    )
    for certs, rows in (first, second, third):
        observations.persist_observation_tables(cert_path, obs_path, certs, rows, max_collections=2)
    certificates, rows = observations.load_observation_tables(cert_path, obs_path)
    assert {certificate.collection_id for certificate in certificates} == {
        _collection_id(b"two"),
        _collection_id(b"three"),
    }
    assert len(rows) == 2


def test_retention_never_guesses_the_order_of_undated_collections(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    observations.persist_observation_tables(
        cert_path, obs_path, *_collection(_collection_id(b"one"), certificate_id=1)
    )
    with pytest.raises(PipelineError, match="collected_at"):
        observations.persist_observation_tables(
            cert_path,
            obs_path,
            *_collection(_collection_id(b"two"), certificate_id=2),
            max_collections=1,
        )


def test_retention_zero_means_no_limit(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    observations.persist_observation_tables(
        cert_path, obs_path, *_collection(_collection_id(b"one"), certificate_id=1)
    )
    observations.persist_observation_tables(
        cert_path,
        obs_path,
        *_collection(_collection_id(b"two"), certificate_id=2),
        max_collections=0,
    )
    assert len(observations.load_certificates(cert_path)) == 2


def test_merge_rejects_conflicting_values_for_the_same_key(tmp_path):
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    observations.persist_observation_tables(
        cert_path, obs_path, *_collection(_collection_id(b"same"))
    )
    conflicting = _certificate(collection_id=_collection_id(b"same"), common_name="other.example")
    with pytest.raises(PipelineError, match="conflicting certificate"):
        observations.persist_observation_tables(
            cert_path,
            obs_path,
            [conflicting],
            [_observation(collection_id=_collection_id(b"same"))],
        )


@pytest.mark.parametrize("mode", ["append", "replace"])
def test_persist_reports_lock_contention_as_a_pipeline_error(tmp_path, mode):
    """A second run holding the advisory lock must fail, not interleave a merge."""
    fcntl = pytest.importorskip("fcntl")
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    lock_path = cert_path.with_name(cert_path.name + ".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(PipelineError, match="observation lock"):
            observations.persist_observation_tables(
                cert_path,
                obs_path,
                *_collection(_collection_id(b"one")),
                mode=mode,
            )
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    # Contention is a hard failure before any table is written.
    assert not cert_path.exists()
    assert not obs_path.exists()


def test_appending_succeeds_after_the_previous_run_released_the_lock(tmp_path):
    fcntl = pytest.importorskip("fcntl")
    cert_path = tmp_path / observations.DEFAULT_CERTIFICATES
    obs_path = tmp_path / observations.DEFAULT_OBSERVATIONS
    observations.persist_observation_tables(
        cert_path, obs_path, *_collection(_collection_id(b"one"), certificate_id=1)
    )

    # The lock file is still there, but the descriptor that held it is closed, so
    # a later run can take the lock and merge its own collection.
    lock_path = cert_path.with_name(cert_path.name + ".lock")
    descriptor = os.open(lock_path, os.O_RDWR)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)

    observations.persist_observation_tables(
        cert_path, obs_path, *_collection(_collection_id(b"two"), certificate_id=2)
    )
    assert len(observations.load_certificates(cert_path)) == 2
