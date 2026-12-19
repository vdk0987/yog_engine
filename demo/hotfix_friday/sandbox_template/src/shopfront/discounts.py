#!/usr/bin/env python3
"""Checkout discount logic; it must never access external payment services."""


def apply_discount(amount: float, discount: float | None) -> float:
    """Applies the requested discount to an order amount."""
    if discount is None:
        raise TypeError("discount must be provided")
    return amount * (1 - discount)
