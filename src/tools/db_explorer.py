"""
Database Explorer Tool Module
Handles database connections and exploration
"""

import sqlite3
from typing import List, Dict, Optional, Tuple, Any
from abc import ABC, abstractmethod


class DatabaseConnection(ABC):
    """Abstract base class for database connections"""
    
    @abstractmethod
    def connect(self) -> bool:
        pass
    
    @abstractmethod
    def disconnect(self) -> bool:
        pass
    
    @abstractmethod
    def execute_query(self, query: str, allow_write: bool = False) -> Tuple[bool, Any]:
        pass
    
    @abstractmethod
    def get_tables(self) -> List[str]:
        pass
    
    @abstractmethod
    def get_table_schema(self, table_name: str) -> Dict:
        pass


class SQLiteConnection(DatabaseConnection):
    """SQLite database connection"""
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.connection = None
        self.cursor = None
        self._allow_write = False
        self._query_write_blocked = False
        self._query_performed_write = False

    _WRITE_ACTIONS = {
        getattr(sqlite3, name)
        for name in (
            "SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE",
            "SQLITE_CREATE_INDEX", "SQLITE_CREATE_TABLE", "SQLITE_CREATE_TEMP_INDEX",
            "SQLITE_CREATE_TEMP_TABLE", "SQLITE_CREATE_TEMP_TRIGGER", "SQLITE_CREATE_TEMP_VIEW",
            "SQLITE_CREATE_TRIGGER", "SQLITE_CREATE_VIEW", "SQLITE_DROP_INDEX",
            "SQLITE_DROP_TABLE", "SQLITE_DROP_TEMP_INDEX", "SQLITE_DROP_TEMP_TABLE",
            "SQLITE_DROP_TEMP_TRIGGER", "SQLITE_DROP_TEMP_VIEW", "SQLITE_DROP_TRIGGER",
            "SQLITE_DROP_VIEW", "SQLITE_CREATE_VTABLE", "SQLITE_DROP_VTABLE",
            "SQLITE_ALTER_TABLE", "SQLITE_REINDEX", "SQLITE_ANALYZE",
            "SQLITE_TRANSACTION", "SQLITE_SAVEPOINT", "SQLITE_ATTACH", "SQLITE_DETACH",
        )
        if hasattr(sqlite3, name)
    }
    _MUTATING_PRAGMAS = {
        "application_id", "auto_vacuum", "cache_size", "foreign_keys", "journal_mode",
        "locking_mode", "secure_delete", "synchronous", "user_version", "writable_schema",
    }
    _ALWAYS_MUTATING_PRAGMAS = {"incremental_vacuum", "optimize"}

    @staticmethod
    def _quote_identifier(identifier: str) -> str:
        """Quote a SQLite identifier. Identifiers cannot use SQL value binding."""
        if not isinstance(identifier, str) or "\x00" in identifier:
            raise ValueError("Invalid SQLite identifier")
        return '"' + identifier.replace('"', '""') + '"'

    def _authorize_statement(self, action, arg1, arg2, _database, _trigger):
        """Block writes unless the caller explicitly opts in for this statement."""
        if action in self._WRITE_ACTIONS:
            if self._allow_write:
                self._query_performed_write = True
                return sqlite3.SQLITE_OK
            self._query_write_blocked = True
            return sqlite3.SQLITE_DENY

        if action == getattr(sqlite3, "SQLITE_PRAGMA", -1):
            pragma_name = str(arg1 or "").lower()
            pragma_changes_state = (
                pragma_name in self._ALWAYS_MUTATING_PRAGMAS
                or (pragma_name in self._MUTATING_PRAGMAS and arg2 is not None)
            )
            if pragma_changes_state:
                if self._allow_write:
                    self._query_performed_write = True
                    return sqlite3.SQLITE_OK
                self._query_write_blocked = True
                return sqlite3.SQLITE_DENY

        # Loading extensions is not part of the database explorer's purpose.
        if action == getattr(sqlite3, "SQLITE_FUNCTION", -1) and str(arg2 or "").lower() == "load_extension":
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    
    def connect(self) -> bool:
        try:
            self.connection = sqlite3.connect(self.db_path)
            self.cursor = self.connection.cursor()
            self.connection.set_authorizer(self._authorize_statement)
            return True
        except Exception as e:
            print(f"SQLite connection error: {e}")
            return False
    
    def disconnect(self) -> bool:
        try:
            if self.connection:
                self.connection.close()
            return True
        except Exception as e:
            print(f"SQLite disconnection error: {e}")
            return False
    
    def execute_query(self, query: str, allow_write: bool = False) -> Tuple[bool, Any]:
        try:
            self._allow_write = allow_write
            self._query_write_blocked = False
            self._query_performed_write = False
            self.cursor.execute(query)
            if self.cursor.description is not None:
                result = self.cursor.fetchall()
            else:
                result = self.cursor.rowcount
            if self._query_performed_write:
                self.connection.commit()
            return True, result
        except Exception as e:
            return False, str(e)
        finally:
            self._allow_write = False
    
    def get_tables(self) -> List[str]:
        try:
            self.cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            )
            return [row[0] for row in self.cursor.fetchall()]
        except Exception as e:
            print(f"Error fetching tables: {e}")
            return []
    
    def get_table_schema(self, table_name: str) -> Dict:
        try:
            if not self._table_exists(table_name):
                return {}
            self.cursor.execute(f"PRAGMA table_info({self._quote_identifier(table_name)})")
            columns = self.cursor.fetchall()
            
            schema = {
                'columns': [
                    {
                        'name': col[1],
                        'type': col[2],
                        'not_null': bool(col[3]),
                        'default': col[4],
                        'primary_key': bool(col[5])
                    }
                    for col in columns
                ]
            }
            return schema
        except Exception as e:
            print(f"Error fetching schema: {e}")
            return {}
    
    def get_table_data(self, table_name: str, limit: int = 100) -> List[Dict]:
        try:
            if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
                raise ValueError("Limit must be a non-negative integer")
            if not self._table_exists(table_name):
                raise ValueError("Table does not exist in the connected database")
            self.cursor.execute(
                f"SELECT * FROM {self._quote_identifier(table_name)} LIMIT ?", (limit,)
            )
            columns = [description[0] for description in self.cursor.description]
            rows = self.cursor.fetchall()
            
            return [
                {col: val for col, val in zip(columns, row)}
                for row in rows
            ]
        except Exception as e:
            print(f"Error fetching table data: {e}")
            return []
    
    def export_table(self, table_name: str) -> List[Dict]:
        try:
            if not self._table_exists(table_name):
                raise ValueError("Table does not exist in the connected database")
            self.cursor.execute(f"SELECT * FROM {self._quote_identifier(table_name)}")
            columns = [description[0] for description in self.cursor.description]
            rows = self.cursor.fetchall()
            
            return [
                {col: val for col, val in zip(columns, row)}
                for row in rows
            ]
        except Exception as e:
            print(f"Error exporting table: {e}")
            return []

    def _table_exists(self, table_name: str) -> bool:
        if not isinstance(table_name, str) or not table_name or "\x00" in table_name:
            return False
        self.cursor.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
            (table_name,),
        )
        return self.cursor.fetchone() is not None

    def get_table_row_count(self, table_name: str) -> int:
        if not self._table_exists(table_name):
            raise ValueError("Table does not exist in the connected database")
        self.cursor.execute(f"SELECT COUNT(*) FROM {self._quote_identifier(table_name)}")
        return int(self.cursor.fetchone()[0])

    @property
    def query_write_blocked(self) -> bool:
        return self._query_write_blocked


class DatabaseExplorer:
    """Main database explorer tool class"""
    
    def __init__(self):
        self.current_connection = None
        self.connection_history = []
    
    def create_sqlite_connection(self, db_path: str) -> bool:
        """Create SQLite connection"""
        try:
            connection = SQLiteConnection(db_path)
            if connection.connect():
                self.current_connection = connection
                self.connection_history.append({
                    'type': 'SQLite',
                    'path': db_path,
                    'status': 'connected'
                })
                return True
            return False
        except Exception as e:
            print(f"Error creating connection: {e}")
            return False
    
    def disconnect(self) -> bool:
        """Disconnect current connection"""
        if self.current_connection:
            disconnected = self.current_connection.disconnect()
            if disconnected:
                self.current_connection = None
            return disconnected
        return False
    
    def get_tables(self) -> List[str]:
        """Get list of tables in current database"""
        if self.current_connection:
            return self.current_connection.get_tables()
        return []
    
    def get_table_info(self, table_name: str) -> Dict:
        """Get table schema and row count"""
        if not self.current_connection:
            return {}
        
        schema = self.current_connection.get_table_schema(table_name)
        if not schema:
            return {}
        
        # Get row count
        try:
            row_count = self.current_connection.get_table_row_count(table_name)
        except Exception:
            row_count = 0
        
        return {
            'name': table_name,
            'schema': schema,
            'row_count': row_count
        }
    
    def get_table_preview(self, table_name: str, limit: int = 100) -> List[Dict]:
        """Get preview of table data"""
        if self.current_connection:
            return self.current_connection.get_table_data(table_name, limit)
        return []
    
    def export_table(self, table_name: str) -> List[Dict]:
        """Export entire table data"""
        if self.current_connection:
            return self.current_connection.export_table(table_name)
        return []
    
    def execute_query(self, query: str, allow_write: bool = False) -> Tuple[bool, Any]:
        """Execute custom SQL; writes are denied unless explicitly approved."""
        if self.current_connection:
            return self.current_connection.execute_query(query, allow_write=allow_write)
        return False, "No connection"

    @property
    def query_write_blocked(self) -> bool:
        """Whether the most recent query was denied because it attempted a write."""
        return bool(
            self.current_connection
            and getattr(self.current_connection, "query_write_blocked", False)
        )
    
    def get_connection_status(self) -> Dict:
        """Get current connection status"""
        if self.current_connection:
            return {
                'connected': True,
                'type': type(self.current_connection).__name__
            }
        return {'connected': False}
    
    def get_connection_history(self) -> List[Dict]:
        """Get connection history"""
        return self.connection_history
