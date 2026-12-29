"""Tests for the NGINX stub_status collector.

Only requests.get is mocked; each case feeds a canned stub_status page back
through the real positional parse.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from fivenines_agent.nginx import nginx_metrics

# Verbatim stub_status layout, trailing spaces included (nginx writes them).
STUB_STATUS = (
    "Active connections: 291 \n"
    "server accepts handled requests\n"
    " 16630948 16630948 31070465 \n"
    "Reading: 6 Writing: 179 Waiting: 106 \n"
)


def _response(text="", status=200, server="nginx/1.24.0"):
    resp = MagicMock()
    resp.status_code = status
    resp.iter_content.side_effect = lambda chunk_size: iter([text.encode()])
    headers = CaseInsensitiveDict()
    if server is not None:
        headers["Server"] = server
    resp.headers = headers
    return resp


def test_stub_status_is_parsed():
    with patch(
        "fivenines_agent.http_body.requests.get", return_value=_response(STUB_STATUS)
    ) as get:
        out = nginx_metrics()

    assert out == {
        "nginx_version": "nginx/1.24.0",
        "active_connections": 291,
        "reading_connections": 6,
        "writing_connections": 179,
        "waiting_connections": 106,
    }
    get.assert_called_once_with(
        "http://127.0.0.1:8080/nginx_status", timeout=5, stream=True
    )


def test_custom_status_url_is_fetched():
    url = "http://localhost/basic_status"
    with patch(
        "fivenines_agent.http_body.requests.get", return_value=_response(STUB_STATUS)
    ) as get:
        assert nginx_metrics(status_page_url=url)["active_connections"] == 291
    get.assert_called_once_with(url, timeout=5, stream=True)


def test_non_200_returns_none():
    with patch(
        "fivenines_agent.http_body.requests.get",
        return_value=_response("Not Found", status=404),
    ):
        assert nginx_metrics() is None


def test_empty_body_returns_none():
    """An empty 200 is not a stub_status page: nothing was read, so the
    read reports None rather than a block with a version alone."""
    with patch("fivenines_agent.http_body.requests.get", return_value=_response("")):
        assert nginx_metrics() is None


def test_truncated_page_returns_none_and_logs_error():
    """A page that is not stub_status (a proxy error page, a truncated
    body) fails the whole read rather than shipping partial counters."""
    with patch(
        "fivenines_agent.http_body.requests.get",
        return_value=_response("Active connections: 3 \n"),
    ), patch("fivenines_agent.nginx.log") as mock_log:
        assert nginx_metrics() is None
    message, level = mock_log.call_args.args
    assert level == "error"
    assert message.startswith("Error collecting NGINX metrics:")


def test_missing_server_header_keeps_the_counts():
    """A response without a Server header (stripped by a proxy, or
    server_tokens off behind another front end) is still a stub_status page:
    the version is null and the counts ship (#233)."""
    with patch(
        "fivenines_agent.http_body.requests.get",
        return_value=_response(STUB_STATUS, server=None),
    ), patch("fivenines_agent.nginx.log") as mock_log:
        out = nginx_metrics()

    assert out == {
        "nginx_version": None,
        "active_connections": 291,
        "reading_connections": 6,
        "writing_connections": 179,
        "waiting_connections": 106,
    }
    mock_log.assert_not_called()


def test_connection_error_returns_none_and_logs_error():
    with patch(
        "fivenines_agent.http_body.requests.get",
        side_effect=requests.exceptions.ConnectionError("refused"),
    ), patch("fivenines_agent.nginx.log") as mock_log:
        assert nginx_metrics() is None
    mock_log.assert_called_once_with("Error collecting NGINX metrics: refused", "error")


@pytest.mark.parametrize(
    "page",
    [
        STUB_STATUS[: STUB_STATUS.index("106") + 1],
        STUB_STATUS.rstrip("\n"),
        STUB_STATUS.replace("Active connections: 291", "Active connections: lots"),
        "<html>\n<body>\n</body>\n</html>\n",
        STUB_STATUS.replace("Waiting: 106 \n", "Waiting: 1\n06 \n"),
        STUB_STATUS.replace("server accepts", "client accepts"),
        STUB_STATUS.replace(" 16630948 16630948", " 16630948 lots"),
    ],
    ids=[
        "cut-mid-number",
        "no-final-newline",
        "bad-active",
        "html",
        "split-line",
        "bad-header",
        "bad-totals",
    ],
)
def test_page_that_is_not_whole_stub_status_returns_none(page):
    """A page cut mid-number ("Waiting: 1" of 106) or of another shape is no
    reading: it fails the whole read rather than shipping a shorter count."""
    with patch(
        "fivenines_agent.http_body.requests.get", return_value=_response(page, server=None)
    ), patch("fivenines_agent.nginx.log") as mock_log:
        assert nginx_metrics() is None
    message, level = mock_log.call_args.args
    assert level == "error"


def test_tengine_style_totals_with_more_columns_are_read():
    page = STUB_STATUS.replace(
        "server accepts handled requests\n 16630948 16630948 31070465 \n",
        "server accepts handled requests request_time\n 16630948 16630948 31070465 77 \n",
    )
    with patch("fivenines_agent.http_body.requests.get", return_value=_response(page)):
        assert nginx_metrics()["waiting_connections"] == 106
