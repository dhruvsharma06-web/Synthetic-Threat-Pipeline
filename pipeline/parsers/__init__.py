"""One parser per honeypot log format; every parser emits the common event schema."""
from . import apache, cowrie, flask, vsftpd

# log folder / Loki job -> line parser. The dataset builder and the live worker share this
# table, so a source can't be read one way for training and another way live.
BY_JOB = {
    "cowrie": cowrie.parse_lines,
    "vsftpd": vsftpd.parse_lines,
    "dvwa": apache.parse_lines,
    "sar2html": apache.parse_lines,
    "victim": flask.parse_lines,
}
