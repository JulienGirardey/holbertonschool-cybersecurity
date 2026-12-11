#!/usr/bin/env python3
"""IntelBroker API client: the HTTP logic.

Synchronous client (requests) and asynchronous client (asyncio +
aiohttp) for the threat intelligence APIs of the mock server
(localhost:5000), with error handling ("Unavailable"), the JSON cache
and a rate limiter (asyncio.Semaphore). When requests or aiohttp are
not installed, small urllib-based stand-ins are used instead.
"""
import asyncio
import json
import socket
import sys
import time
import urllib.error
import urllib.request
from types import SimpleNamespace

from utils import (
    VERBOSE,
    display_name,
    get_cached_result,
    is_unavailable,
    load_cache,
    log_status,
    save_cache,
    store_in_cache,
    unavailable_result,
)

API_BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT_SECONDS = 5
HTTP_OK = 200
INTEL_SOURCES = ("virustotal", "shodan", "abuseipdb")
MAX_CONCURRENT_REQUESTS = 5


class FallbackRequestException(OSError):
    """Base error of the requests fallback (like RequestException)."""


class FallbackConnectionError(FallbackRequestException):
    """The server could not be reached (like requests ConnectionError)."""


class FallbackTimeout(FallbackRequestException):
    """The server did not answer in time (like requests Timeout)."""


class FallbackResponse:
    """Minimal HTTP response with the same interface as requests'.

    Attributes:
        status_code (int): the HTTP status code.
        text (str): the response body.
    """

    def __init__(self, status_code: int, text: str) -> None:
        """Store the status code and the body.

        Input: status_code (int); text (str), the decoded body.
        Output: none.
        """
        self.status_code = status_code
        self.text = text

    def json(self) -> object:
        """Decode the body as JSON.

        Input: none.
        Output: the decoded JSON value.
        Raises: ValueError if the body is not valid JSON.
        """
        return json.loads(self.text)


def fallback_get(url: str, timeout: float = REQUEST_TIMEOUT_SECONDS,
                 **_options) -> FallbackResponse:
    """Send a GET request with urllib, like requests.get() would.

    Used only when the requests library is not installed.

    Input: url (str), the URL to fetch; timeout (float), in seconds.
    Output: a FallbackResponse (status_code, text, json()).
    Raises: FallbackConnectionError, FallbackTimeout or
            FallbackRequestException on network failure.
    """
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return FallbackResponse(response.status, body)
    except urllib.error.HTTPError as error:
        return FallbackResponse(error.code, "")
    except urllib.error.URLError as error:
        if isinstance(error.reason, socket.timeout):
            raise FallbackTimeout(str(error.reason)) from None
        raise FallbackConnectionError(str(error.reason)) from None
    except socket.timeout as error:
        raise FallbackTimeout(str(error)) from None
    except OSError as error:
        raise FallbackConnectionError(str(error)) from None


try:
    import requests
except ImportError:
    requests = SimpleNamespace(
        __name__="requests",
        get=fallback_get,
        exceptions=SimpleNamespace(
            RequestException=FallbackRequestException,
            ConnectionError=FallbackConnectionError,
            Timeout=FallbackTimeout,
        ),
    )
    sys.modules.setdefault("requests", requests)


try:
    import aiohttp
except ImportError:
    aiohttp = None


def build_api_url(api_name: str, ip: str) -> str:
    """Build the URL of a threat intelligence API for an IP.

    Input: api_name (str), e.g. "virustotal"; ip (str), e.g. "1.2.3.4".
    Output: the URL (str), e.g. "http://localhost:5000/virustotal/1.2.3.4".
    """
    return f"{API_BASE_URL}/{api_name}/{ip}"


def query_api(api_name: str, ip: str) -> dict:
    """Send a GET request to one threat intelligence API of the mock.

    Sends GET http://localhost:5000/<api_name>/<ip>, checks that the
    status is 200 and decodes the JSON body.

    Input: api_name (str), the route of the API, e.g. "virustotal";
           ip (str), the IP address to look up.
    Output: the JSON answer as a dict; an empty dict if the API is
            unreachable, does not answer with status 200, or sends
            invalid JSON (a user-friendly [ERROR] line is printed).
    """
    url = build_api_url(api_name, ip)
    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.exceptions.ConnectionError:
        print(f"[ERROR] Cannot reach the {api_name} API "
              f"({API_BASE_URL}). Is mock_api.py running?",
              file=sys.stderr)
        return {}
    except requests.exceptions.RequestException as error:
        print(f"[ERROR] {api_name} request failed: {error}", file=sys.stderr)
        return {}
    if response.status_code != HTTP_OK:
        print(f"[ERROR] {api_name} answered with status "
              f"{response.status_code}.", file=sys.stderr)
        return {}
    try:
        payload = response.json()
    except ValueError:
        print(f"[ERROR] {api_name} sent an invalid JSON answer.",
              file=sys.stderr)
        return {}
    if not isinstance(payload, dict):
        print(f"[ERROR] {api_name} sent an unexpected JSON answer.",
              file=sys.stderr)
        return {}
    return payload


def query_virustotal(ip: str) -> dict:
    """Ask the VirusTotal mock API for the reputation of an IP.

    Input: ip (str), the IP address to look up, e.g. "1.2.3.4".
    Output: the JSON answer as a dict, e.g.
            {"ip": "1.2.3.4", "reputation_score": 2, "malicious": False};
            an empty dict on error.
    """
    return query_api("virustotal", ip)


def query_abuseipdb(ip: str) -> dict:
    """Ask the AbuseIPDB mock API how often an IP was reported.

    Input: ip (str), the IP address to look up, e.g. "1.2.3.4".
    Output: the JSON answer as a dict, with the abuse_confidence_score
            (0-100) and the number of reports, e.g.
            {"ip": "1.2.3.4", "abuse_confidence_score": 42, "reports": 5};
            an empty dict on error.
    """
    return query_api("abuseipdb", ip)


def get_api_name(url: str) -> str:
    """Read the API name from an API URL, for error messages.

    Input: url (str), e.g. "http://localhost:5000/virustotal/1.2.3.4".
    Output: the API name (str), e.g. "virustotal", or the URL itself
            if it does not have the expected shape.
    """
    parts = url.rstrip("/").split("/")
    return parts[-2] if len(parts) >= 2 else url


def get_network_errors() -> tuple:
    """List the exceptions that a failed aiohttp request can raise.

    Input: none.
    Output: a tuple of exception classes: timeouts, OS/network errors,
            and aiohttp.ClientError when aiohttp is installed.
    """
    errors = (asyncio.TimeoutError, OSError)
    if aiohttp is not None:
        errors += (aiohttp.ClientError,)
    return errors


class FallbackAsyncResponse:
    """Async response with the aiohttp interface (status, json()).

    Used only by FallbackAsyncSession, when aiohttp is not installed.
    """

    def __init__(self, response: FallbackResponse) -> None:
        """Wrap a finished FallbackResponse.

        Input: response, the FallbackResponse returned by fallback_get.
        Output: none.
        """
        self.status = response.status_code
        self._response = response

    async def json(self) -> object:
        """Decode the body as JSON.

        Input: none.
        Output: the decoded JSON value.
        Raises: ValueError if the body is not valid JSON.
        """
        return self._response.json()

    async def __aenter__(self) -> "FallbackAsyncResponse":
        """Enter "async with": return the response itself."""
        return self

    async def __aexit__(self, *exc_info) -> bool:
        """Leave "async with": nothing to close, errors propagate."""
        return False


class FallbackAsyncRequest:
    """Awaitable GET request returned by FallbackAsyncSession.get()."""

    def __init__(self, url: str) -> None:
        """Remember the URL to fetch.

        Input: url (str).
        Output: none.
        """
        self.url = url
        self._response = None

    async def __aenter__(self) -> FallbackAsyncResponse:
        """Run the blocking urllib GET in a worker thread.

        Input: none.
        Output: a FallbackAsyncResponse.
        Raises: OSError (FallbackConnectionError...) on network failure.
        """
        loop = asyncio.get_running_loop()
        response = await loop.run_in_executor(None, fallback_get, self.url)
        self._response = FallbackAsyncResponse(response)
        return self._response

    async def __aexit__(self, *exc_info) -> bool:
        """Leave "async with": nothing to close, errors propagate."""
        return False


class FallbackAsyncSession:
    """Minimal stand-in for aiohttp.ClientSession (GET only).

    Used when aiohttp is not installed: each GET runs urllib in a
    worker thread, so several requests still run at the same time.
    """

    def get(self, url: str) -> FallbackAsyncRequest:
        """Prepare a GET request, used with "async with".

        Input: url (str).
        Output: a FallbackAsyncRequest.
        """
        return FallbackAsyncRequest(url)

    async def __aenter__(self) -> "FallbackAsyncSession":
        """Enter "async with": return the session itself."""
        return self

    async def __aexit__(self, *exc_info) -> bool:
        """Leave "async with": nothing to close, errors propagate."""
        return False


def open_http_session():
    """Open the HTTP session used by the async API queries.

    Input: none.
    Output: an aiohttp.ClientSession (5 s timeout) if aiohttp is
            installed, else a FallbackAsyncSession. Use it with
            "async with".
    """
    if aiohttp is None:
        return FallbackAsyncSession()
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT_SECONDS)
    return aiohttp.ClientSession(timeout=timeout)


async def read_json(response) -> object:
    """Decode the JSON body of an aiohttp response.

    aiohttp's response.json() refuses a body whose Content-Type is not
    "application/json"; in that case the text is decoded by hand.

    Input: response, an aiohttp response (or a compatible object).
    Output: the decoded JSON value.
    Raises: ValueError if the body is not valid JSON.
    """
    content_type_error = getattr(aiohttp, "ContentTypeError", None)
    if content_type_error is None:
        return await response.json()
    try:
        return await response.json()
    except content_type_error:
        return json.loads(await response.text())


async def fetch_api(session, url: str) -> dict:
    """Fetch one API URL with aiohttp, without blocking the event loop.

    While this coroutine waits for the server (await), the event loop
    can run other coroutines, so several APIs can be queried at once.
    Every failure is handled here, so one broken API never stops the
    whole script: HTTP errors (404, 500...), unreachable server,
    timeout, invalid or unexpected JSON.

    Input: session (aiohttp.ClientSession), the shared HTTP session;
           url (str), the API URL to GET.
    Output: the JSON answer as a dict; {"error": "Unavailable"} if the
            API failed (a user-friendly [ERROR] line is printed).
    """
    api_name = get_api_name(url)
    try:
        async with session.get(url) as response:
            if response.status != HTTP_OK:
                print(f"[ERROR] {api_name} answered with HTTP status "
                      f"{response.status}: Unavailable.", file=sys.stderr)
                return unavailable_result()
            payload = await read_json(response)
    except ValueError:
        print(f"[ERROR] {api_name} sent an invalid JSON answer: "
              "Unavailable.", file=sys.stderr)
        return unavailable_result()
    except asyncio.TimeoutError:
        print(f"[ERROR] {api_name} did not answer in time: Unavailable.",
              file=sys.stderr)
        return unavailable_result()
    except get_network_errors() as error:
        print(f"[ERROR] {api_name} API unreachable ({API_BASE_URL}): "
              f"{error.__class__.__name__}. Is mock_api.py running?",
              file=sys.stderr)
        return unavailable_result()
    if not isinstance(payload, dict):
        print(f"[ERROR] {api_name} sent an unexpected JSON answer: "
              "Unavailable.", file=sys.stderr)
        return unavailable_result()
    return payload


async def query_api_async(session, api_name: str, ip: str) -> dict:
    """Ask one threat intelligence API about an IP, asynchronously.

    Input: session (aiohttp.ClientSession); api_name (str), e.g.
           "virustotal"; ip (str), the IP address to look up.
    Output: the JSON answer as a dict ({} on error).
    """
    return await fetch_api(session, build_api_url(api_name, ip))


async def query_api_limited(semaphore: asyncio.Semaphore, session,
                            api_name: str, ip: str) -> dict:
    """Query one API, waiting for a free slot of the rate limiter.

    "async with semaphore" takes one of the MAX_CONCURRENT_REQUESTS
    slots; if they are all taken, the coroutine waits (without
    blocking the event loop) until another request gives its slot back.

    Input: semaphore (asyncio.Semaphore), the shared rate limiter;
           session, the HTTP session; api_name (str); ip (str).
    Output: the JSON answer as a dict ({} on error).
    """
    async with semaphore:
        start_time = time.perf_counter()
        answer = await query_api_async(session, api_name, ip)
    elapsed = time.perf_counter() - start_time
    state = "unavailable" if is_unavailable(answer) else "OK"
    log_status(f"[*] {display_name(api_name)} answered in {elapsed:.2f}s "
               f"({state}).", VERBOSE)
    return answer


async def gather_intel(ip: str) -> list:
    """Query VirusTotal, Shodan and AbuseIPDB at the same time, with cache.

    Before querying an API, the cache (cache.json) is checked: if this
    IP was queried less than one hour ago, the cached answer is used.
    The other APIs are launched together with asyncio.gather() on one
    shared HTTP session, and their answers are saved to the cache.
    An asyncio.Semaphore(5) limits the number of requests running at
    the same time, to respect the API limits.

    Input: ip (str), the target IP address.
    Output: a list of 3 dicts, in this order:
            [virustotal_data, shodan_data, abuseipdb_data];
            a source that failed gives {"error": "Unavailable"}.
    """
    cache = load_cache()
    results = {}
    apis_to_query = []
    for api_name in INTEL_SOURCES:
        cached_data = get_cached_result(cache, ip, api_name)
        if cached_data is not None:
            log_status(f"[CACHE] {display_name(api_name)}: using cached "
                       f"data for {ip} (less than 1 hour old).")
            results[api_name] = cached_data
        else:
            apis_to_query.append(api_name)
    for api_name in apis_to_query:
        log_status(f"[+] Querying {display_name(api_name)}...")
    if apis_to_query:
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
        async with open_http_session() as session:
            api_tasks = [query_api_limited(semaphore, session, api_name, ip)
                         for api_name in apis_to_query]
            answers = await asyncio.gather(*api_tasks,
                                           return_exceptions=True)
        for api_name, answer in zip(apis_to_query, answers):
            if not isinstance(answer, dict):
                answer = unavailable_result()
            results[api_name] = answer
            if answer and not is_unavailable(answer):
                store_in_cache(cache, ip, api_name, answer)
        save_cache(cache)
    return [results[api_name] for api_name in INTEL_SOURCES]
