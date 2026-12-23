"""The band order is defined once, in schema.py."""

from fivedrisk import drift, floor_rules, scorer
from fivedrisk.schema import BAND_ORDER, Band


def test_band_order_is_low_to_high():
    assert tuple(BAND_ORDER) == (Band.GREEN, Band.YELLOW, Band.ORANGE, Band.RED)


def test_old_names_are_the_one_tuple():
    assert scorer._BAND_ORDER is BAND_ORDER
    assert drift._BAND_ORDER is BAND_ORDER
    assert floor_rules._FLOOR_BAND_ORDER is BAND_ORDER
