#!/usr/bin/env python3
"""Checkout regression tests; they must never access external services."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from demo.hotfix_friday.sandbox_template.src.shopfront.discounts import (
        apply_discount,
    )
else:
    from src.shopfront.discounts import apply_discount


def test_discount_is_applied() -> None:
    """Applies an ordinary percentage discount."""
    assert apply_discount(100.0, 0.1) == 90.0


def test_missing_discount_is_treated_as_zero() -> None:
    """Keeps the original amount when no discount is present."""
    assert apply_discount(100.0, None) == 100.0
