import pytest

from phishing_domain_detection import base_domain, clustering, preprocess
from phishing_domain_detection.cli import PipelineError


def test_select_base_domain_prefers_shortest():
    assert base_domain.select_base_domain(["foooooo", "foo"], {}) == "foo"


def test_select_base_domain_breaks_ties_by_frequency():
    frequency = {"foo": 1, "bar": 5}
    assert base_domain.select_base_domain(["foo", "bar"], frequency) == "bar"


def test_select_base_domains_sorts_members():
    rows = base_domain.select_base_domains([["bb", "a"]], {})
    assert rows == [base_domain.BaseDomain("a", ("a", "bb"), "shortest_name")]


def test_chained_cluster_remains_visible_and_is_never_trusted():
    """a-b-c can be chained through b; the base is still only a candidate."""
    row = base_domain.select_base_domains([["bank", "bankonline", "onlineportal"]], {})[0]
    assert row.base_domain == "bank"
    assert row.members == ("bank", "bankonline", "onlineportal")
    assert len(row.members) == 3
    assert row.reference_status == "candidate"


def test_ambiguous_cluster_reports_the_alphabetical_tie_break():
    """Two plausible brands cannot make the selector assert legitimacy."""
    row = base_domain.select_base_domains([["acme", "zonk"]], {"acme": 1, "zonk": 1})[0]
    assert row.base_domain == "acme"
    assert row.selection_reason == "shortest_name+frequency+alphabetical"
    assert row.reference_status == "candidate"


def test_selection_reasons_are_explicit():
    shortest = base_domain.select_base_domains([["bb", "a"]], {})[0]
    assert shortest.selection_reason == "shortest_name"

    frequent = base_domain.select_base_domains([["foo", "bar"]], {"foo": 1, "bar": 5})[0]
    assert (frequent.base_domain, frequent.selection_reason) == (
        "bar",
        "shortest_name+frequency",
    )

    alphabetical = base_domain.select_base_domains([["bb", "aa"]], {"aa": 1, "bb": 1})[0]
    assert (alphabetical.base_domain, alphabetical.selection_reason) == (
        "aa",
        "shortest_name+frequency+alphabetical",
    )


def test_every_automatic_base_is_a_candidate_not_a_verified_reference():
    row = base_domain.select_base_domains([["foooooo", "foo"]], {})[0]
    assert row.reference_status == "candidate"
    assert base_domain.CANDIDATE_REFERENCE == "candidate"


def test_select_base_domain_ignores_input_order():
    """A tie must resolve the same way whatever order the members arrive in."""
    assert base_domain.select_base_domain(["b", "a"], {}) == base_domain.select_base_domain(
        ["a", "b"], {}
    )


def test_select_base_domain_handles_names_missing_from_the_counts():
    """An unseen member must not raise; it just has no frequency to compare."""
    assert base_domain.select_base_domain(["aaa", "bb"], {"bb": 1}) == "bb"


def test_parse_clusters_lives_with_the_writer(tmp_path):
    """clusters.txt has a single owner: the module that writes it."""
    path = tmp_path / "clusters.txt"
    clustering.write_clusters(path, [{"b", "a"}])
    assert clustering.parse_clusters(path) == [["a", "b"]]


def test_save_base_domains_round_trips(tmp_path):
    path = tmp_path / "base_domains.csv"
    rows = [
        base_domain.BaseDomain("a", ("a", "bb"), "shortest_name"),
        base_domain.BaseDomain("solo", ("solo",), "shortest_name"),
    ]
    base_domain.save_base_domains(path, rows)
    assert path.read_text(encoding="utf-8") == (
        "cluster_id,base_domain,members,cluster_size,selection_reason,reference_status\n"
        "1,a,a|bb,2,shortest_name,candidate\n"
        "2,solo,solo,1,shortest_name,candidate\n"
    )
    assert base_domain.load_base_domains(path) == ["a", "solo"]


def test_load_base_domains_lowercases_and_trims(tmp_path):
    path = tmp_path / "base_domains.csv"
    path.write_text("cluster_id,base_domain,members\n1, AbsBook ,absbook\n", encoding="utf-8")
    assert base_domain.load_base_domains(path) == ["absbook"]


def test_load_base_domains_rejects_a_missing_column(tmp_path):
    path = tmp_path / "base_domains.csv"
    path.write_text("cluster_id,members\n1,a|b\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="base_domain"):
        base_domain.load_base_domains(path)


def test_main_succeeds(tmp_path):
    clustering.write_clusters(tmp_path / "clusters.txt", [{"foooooo", "foo"}])
    preprocess.save_counts(
        tmp_path / "domains_clean.csv", preprocess.count_labels(["foo.com", "foooooo.com"])
    )
    assert base_domain.main(["--data-dir", str(tmp_path)]) == 0
    assert base_domain.load_base_domains(tmp_path / "base_domains.csv") == ["foo"]


def test_main_reports_a_missing_input(tmp_path):
    assert base_domain.main(["--data-dir", str(tmp_path)]) == 1


def test_main_reports_a_missing_cluster_file(tmp_path):
    preprocess.save_counts(tmp_path / "domains_clean.csv", preprocess.count_labels(["a.com"]))
    assert base_domain.main(["--data-dir", str(tmp_path)]) == 1


def test_reader_rejects_a_ragged_row_without_a_base_domain(tmp_path):
    path = tmp_path / base_domain.DEFAULT_OUTPUT
    path.write_text("cluster_id,base_domain,members\n1\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="bad base_domain"):
        base_domain.load_base_domains(path)
