import csv
import sqlite3

from src.tools.data_dumper import DataDumper
from src.tools.db_explorer import DatabaseExplorer


def test_database_explorer_quotes_identifiers_and_blocks_write_by_default(tmp_path):
    db_path = tmp_path / "local.sqlite"
    connection = sqlite3.connect(db_path)
    connection.execute('CREATE TABLE "odd table" ("value""name" TEXT)')
    connection.execute('INSERT INTO "odd table" VALUES (?)', ("original",))
    connection.commit()
    connection.close()

    explorer = DatabaseExplorer()
    assert explorer.create_sqlite_connection(str(db_path)) is True
    assert explorer.get_table_preview("odd table") == [{"value\"name": "original"}]

    success, error = explorer.execute_query(
        'UPDATE "odd table" SET "value""name" = \'changed\''
    )
    assert success is False
    assert explorer.query_write_blocked is True

    success, _ = explorer.execute_query(
        'UPDATE "odd table" SET "value""name" = \'changed\'', allow_write=True
    )
    assert success is True
    assert explorer.get_table_preview("odd table")[0]["value\"name"] == "changed"
    explorer.disconnect()


def test_database_explorer_rejects_unknown_table_and_invalid_limit(tmp_path):
    db_path = tmp_path / "local.sqlite"
    sqlite3.connect(db_path).close()
    explorer = DatabaseExplorer()
    assert explorer.create_sqlite_connection(str(db_path)) is True

    assert explorer.get_table_preview('missing"; DROP TABLE x;--') == []
    assert explorer.get_table_preview("anything", limit=-1) == []
    explorer.disconnect()


def test_sql_export_quotes_identifiers_and_escapes_values(tmp_path):
    output = tmp_path / "data.sql"
    dumper = DataDumper()

    assert dumper.export_to_sql(
        [{"display\"name": "O'Reilly", "count": 2}], 'odd"table', str(output)
    ) is True
    sql = output.read_text(encoding="utf-8")

    assert 'INSERT INTO "odd""table" ("display""name", "count")' in sql
    assert "'O''Reilly'" in sql


def test_csv_export_with_union_of_columns_and_empty_data(tmp_path):
    dumper = DataDumper()
    output = tmp_path / "data.csv"
    empty = tmp_path / "empty.csv"

    assert dumper.export_to_csv([{"a": 1}, {"b": 2}], str(output)) is True
    with output.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    assert rows == [{"a": "1", "b": ""}, {"a": "", "b": "2"}]

    assert dumper.export_to_csv([], str(empty)) is True
    assert empty.read_text(encoding="utf-8") == ""
