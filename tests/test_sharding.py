"""CI splits the suite with TEST_SHARD (tests/conftest.py): no test may be lost or run twice."""

import pytest

from tests.conftest import in_shard


def test_every_test_is_in_exactly_one_part():
    names = [f"tests/test_a.py::test_b[{i}-\u00e9]" for i in range(500)]
    for name in names:
        assert sum(in_shard(name, f"{part}/5") for part in range(5)) == 1
    assert all(any(in_shard(name, f"{part}/5") for name in names) for part in range(5))


@pytest.mark.parametrize("shard", ["", "1", "5/5", "-1/5", "0/0", "a/b", "1/2/3"])
def test_a_bad_shard_is_an_error(shard):
    with pytest.raises(ValueError):
        in_shard("tests/test_a.py::test_b", shard)
