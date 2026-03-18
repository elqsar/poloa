"""
Core parsing logic for PostgreSQL log files.

This module contains the PostgreSQLLogParser class responsible for
reading and parsing PostgreSQL log files into structured LogEntry objects.
"""

import re
from collections import Counter
from typing import List, Optional

from poloa.models import Config, LogEntry


class PostgreSQLLogParser:
    """Parser for PostgreSQL log files"""

    # Regex pattern for standard PostgreSQL log format
    # Format: YYYY-MM-DD HH:MM:SS TZ:IP(PORT):USER@DATABASE:[PID]:LEVEL:  MESSAGE
    LOG_PATTERN = re.compile(
        r'^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) '
        r'(?P<timezone>\w+):'
        r'(?P<ip>[\d.]+)?\(?(?P<port>\d+)?\)?:'
        r'\[?(?P<user>[^\]@]+)?\]?@'
        r'\[?(?P<database>[^\]]+)?\]?:'
        r'\[(?P<pid>\d+)\]:'
        r'(?P<level>\w+):\s+'
        r'(?P<message>.+)$'
    )

    def __init__(self, filepath: str, config: Optional[Config] = None):
        """Initialize parser with log file path"""
        self.filepath = filepath
        self.config = config
        self.log_pattern = self._compile_pattern(config)
        self.entries: List[LogEntry] = []
        self.stats = {
            'total_lines': 0,
            'parsed_lines': 0,
            'continuation_lines': 0,
            'unparsed_lines': 0,
            'level_counts': Counter(),
            'database_counts': Counter(),
            'user_counts': Counter(),
            'ip_counts': Counter(),
        }

    @classmethod
    def _compile_pattern(cls, config: Optional[Config]) -> re.Pattern:
        """Compile the configured log pattern or fall back to the default one."""
        if config and config.log_format == 'custom' and config.custom_pattern:
            try:
                return re.compile(config.custom_pattern)
            except re.error as exc:
                print(f"Warning: Invalid custom log pattern; using default parser instead: {exc}")

        return cls.LOG_PATTERN

    def parse_line(self, line: str) -> Optional[LogEntry]:
        """Parse a single log line into a LogEntry object"""
        stripped_line = line.strip()
        match = self.log_pattern.match(stripped_line)
        if match:
            data = match.groupdict(default=None)
            return LogEntry(
                timestamp=data.get('timestamp') or '',
                timezone=data.get('timezone') or '',
                ip=data.get('ip'),
                port=data.get('port'),
                user=data.get('user'),
                database=data.get('database'),
                pid=data.get('pid') or '',
                level=(data.get('level') or 'LOG').upper(),
                message=data.get('message') or stripped_line,
                raw_line=stripped_line
            )
        return None

    def parse_file(self) -> 'PostgreSQLLogParser':
        """Parse the entire log file and link DETAIL lines to their parent entries"""
        print(f"Parsing log file: {self.filepath}")

        with open(self.filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()

        for line_num, line in enumerate(lines):
            self.stats['total_lines'] += 1

            # Skip empty lines
            if not line.strip():
                continue

            entry = self.parse_line(line)
            if entry:
                self.entries.append(entry)
                self.stats['parsed_lines'] += 1

                # Update statistics
                self.stats['level_counts'][entry.level] += 1
                if entry.database:
                    self.stats['database_counts'][entry.database] += 1
                if entry.user:
                    self.stats['user_counts'][entry.user] += 1
                if entry.ip:
                    self.stats['ip_counts'][entry.ip] += 1
            else:
                # Likely a continuation line (starts with tab or spaces)
                # Append to the last entry's message if it exists
                if self.entries and (line.startswith('\t') or line.startswith('  ')):
                    self.stats['continuation_lines'] += 1
                    self.entries[-1].message += '\n' + line.strip()
                else:
                    self.stats['unparsed_lines'] += 1

        print(f"Parsed {self.stats['parsed_lines']} out of {self.stats['total_lines']} lines")
        return self
