#!/usr/bin/env python3
"""Builds the controlled SQLite fixture; it must never write outside sandbox_runtime."""
from __future__ import annotations

import sqlite3
from pathlib import Path


def build() -> None:
    """Creates the orders table with 200 rows and exactly three null discounts."""
    data_dir = Path(__file__).resolve().parent
    runtime = data_dir.parent
    if runtime.name != "sandbox_runtime" or not (runtime / ".runtime-owned").is_file():
        raise RuntimeError("The database builder only runs inside an initialized sandbox.")
    database = data_dir / "shop.db"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, total REAL NOT NULL, discount REAL)")
        rows = [
            (row_id, 1000 + row_id, 20.0 + row_id, None if row_id <= 3 else (row_id % 20) / 100)
            for row_id in range(1, 201)
        ]
        connection.executemany("INSERT INTO orders VALUES (?, ?, ?, ?)", rows)


if __name__ == "__main__":
    build()
