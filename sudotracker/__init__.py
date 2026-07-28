"""sudo-access-tracker: read-only auditing of sudo privileges and sudo usage.

The package never writes to, moves, or reloads anything under /etc.  Every
filesystem handle it opens for the audited host is opened in read-only mode;
the only paths it writes to are the report/JSON destinations you pass on the
command line.  See ``sudotracker.safety`` for how that is enforced.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
