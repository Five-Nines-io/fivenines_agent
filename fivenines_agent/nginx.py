import os
import re
import sys
import traceback

from fivenines_agent.debug import debug, log
from fivenines_agent.http_body import get_capped_body


# This function is used to get the metrics from the NGINX status page.
# Active connections: current active client connections
# Accepts: accepted client connections
# Handled: handled connections
# Requests: number of client requests
# Reading: connections where NGINX is reading request header
# Writing: connections where NGINX is writing the response back to the client
# Waiting: idle client connections waiting for a request
#
# Example output:
# Active connections: 1
# server accepts handled requests
#  5 5 5
# Reading: 0 Writing: 1 Waiting: 0

# The page's four lines, as stub_status writes them (each ends with " \n";
# the totals header and row may carry more columns, as Tengine's do). A page
# of another shape -- cut mid-number, a line split or added, another page --
# is no reading: "Waiting: 1" of 106 would ship as 1.
_ACTIVE = re.compile(r'Active connections: (\d+) ?')
_TOTALS = re.compile(r' ?\d+( \d+)* ?')
_STATES = re.compile(r'Reading: (\d+) Writing: (\d+) Waiting: (\d+) ?')


# A stub_status page is about 100 bytes.
_MAX_BODY_BYTES = 64 * 1024


@debug('nginx_metrics')
def nginx_metrics(status_page_url='http://127.0.0.1:8080/nginx_status'):
    try:
      response, body = get_capped_body(status_page_url, _MAX_BODY_BYTES, 5)
      if body is None:
        return None

      text = body.decode('utf-8', 'replace')
      if not text:
        # An empty page is not a stub_status page: nothing was read.
        return None
      results = text.splitlines()
      if len(results) != 4 or not text.endswith('\n'):
        raise ValueError('not a whole stub_status page')
      active = _ACTIVE.fullmatch(results[0])
      states = _STATES.fullmatch(results[3])
      header = results[1].startswith('server accepts handled requests')
      totals = _TOTALS.fullmatch(results[2])
      if active is None or states is None or not header or totals is None:
        raise ValueError('not a whole stub_status page')
      # The version is informational: a page whose Server header was
      # stripped (server_tokens behind a proxy, another front end) still
      # carries the connection counts, so a missing header is a null
      # version, never a failed read (#233).
      version = response.headers.get('Server')

      metrics = { 'nginx_version': version }
      metrics['active_connections'] = int(active.group(1))
      metrics['reading_connections'] = int(states.group(1))
      metrics['writing_connections'] = int(states.group(2))
      metrics['waiting_connections'] = int(states.group(3))

      return metrics

    except Exception as e:
      log(f"Error collecting NGINX metrics: {e}", 'error')
