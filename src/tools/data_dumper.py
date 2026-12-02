"""
Data Dumping Tool Module
Handles data extraction and export from various sources
"""

import json
import csv
import sqlite3
import math
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime


class DataDumper:
    """Main data dumping tool class"""
    
    def __init__(self):
        self.last_dump = None
        self.dump_history = []

    @staticmethod
    def _sql_identifier(identifier: str) -> str:
        """Quote an SQL identifier using standard double-quote escaping."""
        if not isinstance(identifier, str) or not identifier or "\x00" in identifier:
            raise ValueError("SQL table and column names must be non-empty strings")
        return '"' + identifier.replace('"', '""') + '"'

    @staticmethod
    def _sql_literal(value: Any) -> str:
        """Render a Python value as a SQL literal without executing it."""
        if value is None:
            return "NULL"
        if isinstance(value, bool):
            return "1" if value else "0"
        if isinstance(value, int):
            return str(value)
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("SQL export does not support non-finite float values")
            return repr(value)
        if isinstance(value, bytes):
            return "X'" + value.hex() + "'"
        # Dates, decimals, and other scalar values are exported as text.
        return "'" + str(value).replace("'", "''") + "'"
        
    def export_to_json(self, data: List[Dict], filename: str) -> bool:
        """Export data to JSON format"""
        try:
            output_path = Path(filename)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, default=str)
            
            self._record_dump("JSON", filename, len(data))
            return True
        except Exception as e:
            print(f"Error exporting to JSON: {e}")
            return False
    
    def export_to_csv(self, data: List[Dict], filename: str) -> bool:
        """Export data to CSV format"""
        try:
            output_path = Path(filename)
            output_path.parent.mkdir(parents=True, exist_ok=True)

            fieldnames = list(dict.fromkeys(
                key for row in data for key in row.keys()
            )) if data else []
            
            with open(output_path, 'w', newline='', encoding='utf-8') as f:
                if fieldnames:
                    writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                    writer.writeheader()
                    writer.writerows(data)
            
            self._record_dump("CSV", filename, len(data))
            return True
        except Exception as e:
            print(f"Error exporting to CSV: {e}")
            return False
    
    def export_to_sql(self, data: List[Dict], table_name: str, 
                     filename: str) -> bool:
        """Export data to SQL INSERT statements"""
        try:
            quoted_table = self._sql_identifier(table_name)
            output_path = Path(filename)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(output_path, 'w', encoding='utf-8') as f:
                if not data:
                    f.write("-- No rows to export.\n")
                    self._record_dump("SQL", filename, 0)
                    return True
                
                columns = list(dict.fromkeys(key for row in data for key in row.keys()))
                if not columns:
                    raise ValueError("Rows must include at least one column")
                if not all(isinstance(column, str) for column in columns):
                    raise ValueError("Column names must be strings")
                quoted_columns = ", ".join(self._sql_identifier(column) for column in columns)
                f.write(f"-- Dumped at {datetime.now().isoformat()}\n\n")
                f.write(f"INSERT INTO {quoted_table} ({quoted_columns}) VALUES\n")
                
                for i, row in enumerate(data):
                    values = [self._sql_literal(row.get(col)) for col in columns]
                    
                    separator = "," if i < len(data) - 1 else ";"
                    f.write(f"({', '.join(values)}){separator}\n")
            
            self._record_dump("SQL", filename, len(data))
            return True
        except Exception as e:
            print(f"Error exporting to SQL: {e}")
            return False
    
    def import_from_json(self, filename: str) -> Optional[List[Dict]]:
        """Import data from JSON file"""
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data if isinstance(data, list) else [data]
        except Exception as e:
            print(f"Error importing JSON: {e}")
            return None
    
    def import_from_csv(self, filename: str) -> Optional[List[Dict]]:
        """Import data from CSV file"""
        try:
            data = []
            with open(filename, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                data = list(reader)
            return data
        except Exception as e:
            print(f"Error importing CSV: {e}")
            return None
    
    def filter_data(self, data: List[Dict], filters: Dict[str, Any]) -> List[Dict]:
        """Filter data based on criteria"""
        filtered = data
        for key, value in filters.items():
            filtered = [item for item in filtered if item.get(key) == value]
        return filtered
    
    def get_dump_history(self) -> List[Dict]:
        """Get history of dump operations"""
        return self.dump_history
    
    def _record_dump(self, format_type: str, filename: str, record_count: int):
        """Record dump operation in history"""
        record = {
            'timestamp': datetime.now().isoformat(),
            'format': format_type,
            'filename': filename,
            'records': record_count
        }
        self.dump_history.append(record)
        self.last_dump = record
