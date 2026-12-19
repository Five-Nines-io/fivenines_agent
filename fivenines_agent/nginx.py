import os
import re
import sys
import traceback
import requests

from fivenines_agent.debug import debug, log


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

# The two lines read, as stub_status writes them (each ends with " \n"). A
# line that does not match whole -- a page cut mid-number, another page --
# is no reading: "Waiting: 1" of 106 would ship as 1.
_ACTIVE = re.compile(r'Active connections: (\d+) ?')
_STATES = re.compile(r'Reading: (\d+) Writing: (\d+) Waiting: (\d+) ?')


@debug('nginx_metrics')
def nginx_metrics(status_page_url='http://127.0.0.1:8080/nginx_status'):
    try:
      response = requests.get(status_page_url, timeout=5)
      if response.status_code != 200:
        return None

      text = response.text
      if not text:
        # An empty page is not a stub_status page: nothing was read.
        return None
      results = text.splitlines()
      active = _ACTIVE.fullmatch(results[0])
      states = _STATES.fullmatch(results[3]) if len(results) > 3 else None
      if not text.endswith('\n') or active is None or states is None:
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
