"""Tests for the Caddy admin API collector.

Only requests.get is mocked: each case routes the three admin API endpoints
(/config/, /reverse_proxy/upstreams, /pki/ca/local) to canned responses and
the real collector builds the payload from them.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from fivenines_agent.caddy import caddy_metrics

ADMIN = "http://localhost:2019"

CONFIG = {
    "apps": {
        "http": {
            "servers": {
                "srv0": {"listen": [":443"]},
                "srv1": {"listen": [":80"]},
            }
        },
        "tls": {"automation": {"policies": [{"subjects": ["example.com"]}]}},
    }
}

# What a current Caddy (2.5.2+) answers /reverse_proxy/upstreams with:
# address, num_requests and fails only, no health flag.
UPSTREAMS = [
    {"address": "10.0.0.1:8080", "num_requests": 4, "fails": 0},
    {"address": "10.0.0.2:8080", "num_requests": 1, "fails": 3},
]

# What Caddy up to 2.5.1 answered: each row carried `healthy`.
UPSTREAMS_WITH_HEALTH = [
    {"address": "10.0.0.1:8080", "healthy": True, "num_requests": 4, "fails": 0},
    {"address": "10.0.0.2:8080", "healthy": False, "num_requests": 1, "fails": 3},
]

NULL_UPSTREAMS = {
    "upstreams": None,
    "upstreams_total": None,
    "upstreams_healthy": None,
    "upstreams_unhealthy": None,
}

NULL_PKI = {"pki_enabled": None, "pki_root_cn": None, "pki_intermediate_cn": None}

PKI = {
    "id": "local",
    "root_common_name": "Caddy Local Authority - 2026 ECC Root",
    "intermediate_common_name": "Caddy Local Authority - ECC Intermediate",
}


def _response(body=None, status=200, raises=None):
    """A stand-in requests.Response whose .json() returns *body* (or raises
    *raises*, as a body that is not JSON does)."""
    resp = MagicMock()
    resp.status_code = status
    if raises is not None:
        resp.json.side_effect = raises
    else:
        resp.json.return_value = body
    return resp


def _route(config=None, upstreams=None, pki=None):
    """requests.get side effect mapping each admin endpoint to a response (or
    an exception instance to raise)."""
    routes = {
        f"{ADMIN}/config/": config,
        f"{ADMIN}/reverse_proxy/upstreams": upstreams,
        f"{ADMIN}/pki/ca/local": pki,
    }

    def fake_get(url, timeout):
        assert timeout == 5
        outcome = routes[url]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return fake_get


def _collect(config, upstreams=None, pki=None):
    fake_get = _route(
        config=config,
        upstreams=_response(UPSTREAMS) if upstreams is None else upstreams,
        pki=_response(PKI) if pki is None else pki,
    )
    with patch("fivenines_agent.caddy.requests.get", side_effect=fake_get):
        return caddy_metrics()


def test_full_payload_from_a_current_caddy():
    """A current Caddy sends no health flag: each row's `healthy` and the two
    rollups are null (unknown), the counts are kept (#234)."""
    fake_get = _route(
        config=_response(CONFIG), upstreams=_response(UPSTREAMS), pki=_response(PKI)
    )
    with patch("fivenines_agent.caddy.requests.get", side_effect=fake_get) as get:
        out = caddy_metrics()

    assert out == {
        "config_loaded": True,
        "upstreams": [
            {
                "address": "10.0.0.1:8080",
                "num_requests": 4,
                "fails": 0,
                "healthy": None,
            },
            {
                "address": "10.0.0.2:8080",
                "num_requests": 1,
                "fails": 3,
                "healthy": None,
            },
        ],
        "upstreams_total": 2,
        "upstreams_healthy": None,
        "upstreams_unhealthy": None,
        "pki_enabled": True,
        "pki_root_cn": "Caddy Local Authority - 2026 ECC Root",
        "pki_intermediate_cn": "Caddy Local Authority - ECC Intermediate",
        "apps_configured": ["http", "tls"],
        "http_servers_count": 2,
        "tls_automation_policies": 1,
    }
    assert get.call_count == 3


def test_health_flags_of_an_older_caddy_are_counted():
    """Caddy up to 2.5.1 sent `healthy` on every row: the rollups count it."""
    out = _collect(_response(CONFIG), upstreams=_response(UPSTREAMS_WITH_HEALTH))

    assert [u["healthy"] for u in out["upstreams"]] == [True, False]
    assert out["upstreams_total"] == 2
    assert out["upstreams_healthy"] == 1
    assert out["upstreams_unhealthy"] == 1


def test_rollups_are_null_unless_every_row_carries_a_boolean_flag():
    """One row without a usable flag (absent, or not a boolean) makes the
    healthy/unhealthy counts unknown; the rows keep the flags they had."""
    rows = [
        {"address": "a:1", "healthy": False},
        {"address": "b:1", "healthy": "false"},
        {"address": "c:1"},
    ]
    out = _collect(_response(CONFIG), upstreams=_response(rows))

    assert [u["healthy"] for u in out["upstreams"]] == [False, None, None]
    assert out["upstreams_total"] == 3
    assert out["upstreams_healthy"] is None
    assert out["upstreams_unhealthy"] is None


def test_no_upstreams_is_zero_of_zero():
    """Caddy with no reverse proxy answers []: that is a reading, 0 of 0."""
    out = _collect(_response(CONFIG), upstreams=_response([]))

    assert out["upstreams"] == []
    assert out["upstreams_total"] == 0
    assert out["upstreams_healthy"] == 0
    assert out["upstreams_unhealthy"] == 0


def test_upstream_row_fields_missing_or_of_another_type_are_unknown():
    """A counter Caddy did not send as an integer is unknown, never 0 nor
    a float such as 1e999, which would serialize as Infinity and make the
    whole payload unreadable; an address that is not a string is unknown."""
    rows = [
        {},
        {"address": 7, "num_requests": float("inf"), "fails": True},
        {"address": None, "num_requests": 4, "fails": 0},
        {"address": "10.0.0.9:80", "num_requests": 1.5, "fails": "3"},
    ]
    out = _collect(_response({}), upstreams=_response(rows))

    assert out["upstreams"] == [
        {"address": None, "num_requests": None, "fails": None, "healthy": None},
        {"address": None, "num_requests": None, "fails": None, "healthy": None},
        {"address": None, "num_requests": 4, "fails": 0, "healthy": None},
        {
            "address": "10.0.0.9:80",
            "num_requests": None,
            "fails": None,
            "healthy": None,
        },
    ]
    assert out["upstreams_total"] == 4


def test_custom_admin_url_is_used_for_every_endpoint():
    base = "http://127.0.0.1:2020"
    seen = []

    def fake_get(url, timeout):
        seen.append(url)
        return _response({}, status=404)

    with patch("fivenines_agent.caddy.requests.get", side_effect=fake_get):
        assert caddy_metrics(admin_api_url=base) is None
    # A non-200 /config/ stops before the other two endpoints.
    assert seen == [f"{base}/config/"]


def test_non_200_config_returns_none():
    fake_get = _route(config=_response({}, status=403))
    with patch("fivenines_agent.caddy.requests.get", side_effect=fake_get) as get:
        assert caddy_metrics() is None
    get.assert_called_once()


@pytest.mark.parametrize(
    "upstreams",
    [
        requests.exceptions.ConnectionError("reset"),
        requests.exceptions.Timeout("slow"),
        _response(None, status=404),
        _response(None, status=500),
        _response(raises=ValueError("Expecting value")),
        _response(None),
        _response({"address": "a:1"}),
        _response([{"address": "a:1"}, "b:1"]),
    ],
    ids=[
        "reset",
        "timeout",
        "404",
        "500",
        "not-json",
        "null",
        "object",
        "row-not-object",
    ],
)
def test_failed_upstreams_read_is_null_in_one_shape(upstreams):
    """Whatever made the upstreams read fail, its four keys are null: never 0
    unhealthy upstreams (a false all-clear), never a missing key on one
    failure and a number on another (#234). The rest still ships."""
    with patch("fivenines_agent.caddy.log") as mock_log:
        out = _collect(_response(CONFIG), upstreams=upstreams)

    assert {k: out[k] for k in NULL_UPSTREAMS} == NULL_UPSTREAMS
    assert out["config_loaded"] is True
    assert out["pki_enabled"] is True
    assert out["http_servers_count"] == 2
    message, level = mock_log.call_args.args
    assert message.startswith("Could not fetch Caddy upstreams: ")
    assert level == "debug"


@pytest.mark.parametrize(
    "pki",
    [
        requests.exceptions.Timeout("slow"),
        _response(None, status=404),
        _response(raises=ValueError("Expecting value")),
        _response(None),
        _response(["local"]),
        _response({"error": "unavailable"}),
        _response({"id": "other", "root_common_name": "x"}),
    ],
    ids=["timeout", "404", "not-json", "null", "list", "error-object", "other-ca"],
)
def test_failed_pki_read_is_null_in_one_shape(pki):
    """Caddy answers the default CA id even without a PKI app, so a failed
    read is unknown, not "PKI disabled"."""
    with patch("fivenines_agent.caddy.log") as mock_log:
        out = _collect(_response(CONFIG), pki=pki)

    assert {k: out[k] for k in NULL_PKI} == NULL_PKI
    assert out["upstreams_total"] == 2
    message, level = mock_log.call_args.args
    assert message.startswith("Could not fetch Caddy PKI: ")
    assert level == "debug"


def test_pki_names_that_are_not_strings_are_unknown():
    pki = {"id": "local", "intermediate_common_name": 7}
    out = _collect(_response(CONFIG), pki=_response(pki))
    assert out["pki_enabled"] is True
    assert out["pki_root_cn"] is None
    assert out["pki_intermediate_cn"] is None


@pytest.mark.parametrize(
    "config",
    [None, {}, {"apps": None}, {"apps": {"http": None, "tls": None}}],
    ids=["null-config", "empty", "null-apps", "null-app-members"],
)
def test_no_apps_counts_zero(config):
    """No config, no apps, or an app written as null (#234: {"apps": null}
    used to fail the whole collector) is a config without them: the counts
    are 0, not unknown."""
    out = _collect(_response(config))

    assert out["config_loaded"] is (config is not None)
    assert out["apps_configured"] == (
        ["http", "tls"] if config and config.get("apps") else []
    )
    assert out["http_servers_count"] == 0
    assert out["tls_automation_policies"] == 0
    assert out["upstreams_total"] == 2


def test_null_tls_policies_count_as_zero():
    config = {"apps": {"tls": {"automation": {"policies": None}}}}
    out = _collect(_response(config))

    assert out["apps_configured"] == ["tls"]
    assert out["http_servers_count"] == 0
    assert out["tls_automation_policies"] == 0


@pytest.mark.parametrize(
    "config", [["apps"], "unavailable", 0], ids=["list", "string", "number"]
)
def test_config_that_is_not_an_object_returns_none(config):
    """Caddy answers /config/ with an object, or null with no config loaded:
    JSON of any other shape is not a Caddy admin API, so nothing is read."""
    with patch(
        "fivenines_agent.caddy.requests.get",
        side_effect=_route(config=_response(config)),
    ) as fake_get, patch("fivenines_agent.caddy.log") as mock_log:
        assert caddy_metrics() is None
    assert fake_get.call_count == 1
    mock_log.assert_called_once_with(
        "Caddy admin API answered /config/ with no config object", "debug"
    )


def test_unknown_apps_shape_nulls_the_app_counts():
    out = _collect(_response({"apps": ["http"]}))

    assert out["apps_configured"] is None
    assert out["http_servers_count"] is None
    assert out["tls_automation_policies"] is None
    assert out["upstreams_total"] == 2


def test_unknown_member_shape_nulls_only_its_own_count():
    config = {
        "apps": {
            "http": {"servers": ["srv0"]},
            "tls": {"automation": {"policies": [{}, {}]}},
        }
    }
    out = _collect(_response(config))
    assert out["apps_configured"] == ["http", "tls"]
    assert out["http_servers_count"] is None
    assert out["tls_automation_policies"] == 2

    config = {
        "apps": {
            "http": {"servers": {"srv0": {}}},
            "tls": {"automation": {"policies": {"subjects": []}}},
        }
    }
    out = _collect(_response(config))
    assert out["http_servers_count"] == 1
    assert out["tls_automation_policies"] is None

    config = {"apps": {"http": "on", "tls": {"automation": 1}}}
    out = _collect(_response(config))
    assert out["http_servers_count"] is None
    assert out["tls_automation_policies"] is None


def test_connection_refused_returns_none_logged_at_debug():
    fake_get = _route(config=requests.exceptions.ConnectionError("refused"))
    with patch("fivenines_agent.caddy.requests.get", side_effect=fake_get), patch(
        "fivenines_agent.caddy.log"
    ) as mock_log:
        assert caddy_metrics() is None
    mock_log.assert_called_once_with("Cannot connect to Caddy admin API", "debug")


def test_unparseable_config_returns_none_logged_at_error():
    """Caddy always answers /config/ with JSON (null with no config loaded):
    an HTML page, or an empty body, is not Caddy's admin API."""
    for body in ("Expecting value", "Expecting value: line 1 column 1 (char 0)"):
        config = _response(raises=ValueError(body))
        fake_get = _route(config=config)
        with patch("fivenines_agent.caddy.requests.get", side_effect=fake_get), patch(
            "fivenines_agent.caddy.log"
        ) as mock_log:
            assert caddy_metrics() is None
        mock_log.assert_called_once_with(
            f"Error collecting Caddy metrics: {body}", "error"
        )
