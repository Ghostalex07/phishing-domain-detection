"""Unit 4: derived hostname lifecycle report."""

import csv

import pytest

from phishing_domain_detection import lifecycle, observations
from phishing_domain_detection.cli import PipelineError

CID = observations.collection_id(b"collection")
OTHER = observations.collection_id(b"other")


def _certificate(certificate_id=1, collection_id=CID, **overrides):
    values = {
        "collection_id": collection_id,
        "certificate_id": certificate_id,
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


def _observation(certificate_id=1, collection_id=CID, hostname="www.example.com", **overrides):
    values = {
        "collection_id": collection_id,
        "certificate_id": certificate_id,
        "hostname_raw": hostname,
        "hostname_normalized": hostname,
        "registrable_domain": "example.com",
    }
    values.update(overrides)
    return observations.Observation(**values)


def test_schema_order_is_explicit():
    assert lifecycle.LIFECYCLE_FIELDS == (
        "hostname_normalized",
        "registrable_domain",
        "ct_first_entry",
        "ct_last_entry",
        "certificate_count",
        "issuer_count",
        "system_first_observed",
        "system_last_observed",
        "observation_count",
        "collection_count",
    )


def test_groups_by_hostname_and_counts_certificates_and_observations():
    certificates = [
        _certificate(1, entry_timestamp="2013-01-01T00:00:00"),
        _certificate(2, entry_timestamp="2014-01-01T00:00:00"),
    ]
    rows = [
        _observation(1),
        _observation(2),
        _observation(2, hostname="api.example.com", registrable_domain="example.com"),
    ]
    result = lifecycle.build_lifecycle(certificates, rows)
    assert [row.hostname_normalized for row in result] == ["api.example.com", "www.example.com"]
    www = result[1]
    assert www.registrable_domain == "example.com"
    assert www.certificate_count == 2
    assert www.issuer_count == 1
    assert www.observation_count == 2
    assert www.collection_count == 1
    assert www.ct_first_entry == "2013-01-01T00:00:00"
    assert www.ct_last_entry == "2014-01-01T00:00:00"


def test_one_certificate_seen_in_two_collections_is_one_certificate():
    """The same cert in two collections is one certificate, two observations."""
    certificates = [
        _certificate(1, collection_id=CID, collected_at="2026-01-01T00:00:00+00:00"),
        _certificate(1, collection_id=OTHER, collected_at="2026-02-01T00:00:00+00:00"),
    ]
    rows = [_observation(1, collection_id=CID), _observation(1, collection_id=OTHER)]
    row = lifecycle.build_lifecycle(certificates, rows)[0]
    assert row.certificate_count == 1
    assert row.observation_count == 2
    assert row.collection_count == 2
    assert row.issuer_count == 1


def test_system_observation_bounds_come_only_from_collected_at():
    certificates = [
        _certificate(
            1,
            collected_at="2026-01-01T00:00:00+00:00",
            entry_timestamp="2013-01-01T00:00:00",
        ),
        _certificate(
            2,
            collected_at="2026-02-01T00:00:00+00:00",
            entry_timestamp="2014-01-01T00:00:00",
        ),
    ]
    row = lifecycle.build_lifecycle(certificates, [_observation(1), _observation(2)])[0]
    assert row.ct_first_entry == "2013-01-01T00:00:00"
    assert row.ct_last_entry == "2014-01-01T00:00:00"
    assert row.system_first_observed == "2026-01-01T00:00:00+00:00"
    assert row.system_last_observed == "2026-02-01T00:00:00+00:00"


def test_unknown_timestamps_stay_empty_never_invented():
    row = lifecycle.build_lifecycle(
        [_certificate(entry_timestamp="", collected_at="")], [_observation()]
    )[0]
    assert row.ct_first_entry == ""
    assert row.ct_last_entry == ""
    assert row.system_first_observed == ""
    assert row.system_last_observed == ""


def test_mixed_naive_and_aware_ct_timestamps_do_not_claim_bounds():
    certificates = [
        _certificate(1, entry_timestamp="2013-01-01T00:00:00"),
        _certificate(2, entry_timestamp="2014-01-01T00:00:00+00:00"),
    ]
    row = lifecycle.build_lifecycle(certificates, [_observation(1), _observation(2)])[0]
    assert row.ct_first_entry == ""
    assert row.ct_last_entry == ""


def test_issuer_count_uses_ca_id_when_present_and_name_otherwise():
    certificates = [
        _certificate(1, issuer_ca_id=7, issuer_name="Old Name"),
        _certificate(2, issuer_ca_id=7, issuer_name="New Name"),
        _certificate(3, issuer_ca_id=None, issuer_name="Name Only"),
    ]
    rows = [_observation(1), _observation(2), _observation(3)]
    assert lifecycle.build_lifecycle(certificates, rows)[0].issuer_count == 2


def test_hostname_with_inconsistent_registrable_domains_is_rejected():
    certificates = [_certificate()]
    rows = [_observation(1, hostname="a.example.com", registrable_domain="other.com")]
    with pytest.raises(PipelineError, match="registrable_domain"):
        lifecycle.build_lifecycle(certificates, rows)


def test_save_and_load_round_trip_are_deterministic(tmp_path):
    rows = lifecycle.build_lifecycle(
        [_certificate()], [_observation(), _observation(hostname="api.example.com")]
    )
    path = tmp_path / "hostname_lifecycle.csv"
    lifecycle.save_lifecycle(path, rows)
    assert lifecycle.load_lifecycle(path) == rows
    before = path.read_bytes()
    lifecycle.save_lifecycle(path, list(reversed(rows)))
    assert path.read_bytes() == before


def test_reader_rejects_a_bad_count(tmp_path):
    path = tmp_path / "hostname_lifecycle.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(lifecycle.LIFECYCLE_FIELDS)
        writer.writerow(["www.example.com", "example.com", "", "", "not-a-count", 1, "", "", 1, 1])
    with pytest.raises(PipelineError, match="certificate_count"):
        lifecycle.load_lifecycle(path)


def test_reader_rejects_an_unsafe_hostname(tmp_path):
    path = tmp_path / "hostname_lifecycle.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(lifecycle.LIFECYCLE_FIELDS)
        writer.writerow(["=cmd", "example.com", "", "", 1, 1, "", "", 1, 1])
    with pytest.raises(PipelineError, match="hostname_normalized"):
        lifecycle.load_lifecycle(path)


def test_cli_writes_a_lifecycle_report_from_the_observation_tables(tmp_path):
    observations.save_observation_tables(
        tmp_path / observations.DEFAULT_CERTIFICATES,
        tmp_path / observations.DEFAULT_OBSERVATIONS,
        [_certificate()],
        [_observation()],
    )
    assert lifecycle.main(["--data-dir", str(tmp_path)]) == 0
    assert lifecycle.load_lifecycle(tmp_path / lifecycle.DEFAULT_OUTPUT) == (
        lifecycle.build_lifecycle([_certificate()], [_observation()])
    )
