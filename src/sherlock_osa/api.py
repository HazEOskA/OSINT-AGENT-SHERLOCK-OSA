from __future__ import annotations

import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from sherlock_osa.capability_registry import build_capability_registry
from sherlock_osa.emailosint import EmailOsintClient
from sherlock_osa.errors import SherlockError
from sherlock_osa.service import MissionService
from sherlock_osa.world_atlas import atlas_overview, atlas_catalog


MISSION_PATH = re.compile(r"^/api/v1/missions/([0-9a-f-]{36})$")
REPLAY_PATH = re.compile(r"^/api/v1/missions/([0-9a-f-]{36})/replay$")
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/tools": ("tools.html", "text/html; charset=utf-8"),
    "/tools/": ("tools.html", "text/html; charset=utf-8"),
    "/assets/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/assets/parity.css": ("parity.css", "text/css; charset=utf-8"),
    "/assets/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/assets/parity.js": ("parity.js", "text/javascript; charset=utf-8"),
    "/assets/atlas.css": ("atlas.css", "text/css; charset=utf-8"),
    "/assets/atlas.js": ("atlas.js", "text/javascript; charset=utf-8"),
}


def handler_factory(service: Any) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "SherlockOSA/0.7.0"
        sys_version = ""

        def log_message(self, format_string: str, *args: object) -> None:
            super().log_message(format_string, *args)

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self' https://raw.githubusercontent.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
            self.send_header("Cache-Control", "no-store")

        def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: object) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self._send_bytes(status, body, "application/json; charset=utf-8")

        def _start_sse(self) -> None:
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "close")
            self.end_headers()

        def _sse(self, event: str, payload: object) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            frame = f"event: {event}\ndata: {body}\n\n".encode("utf-8")
            self.wfile.write(frame)
            self.wfile.flush()

        def _authorised(self) -> bool:
            api_key = str(getattr(service.settings, "api_key", "") or "")
            if not api_key:
                # Fail closed: without a configured operator key nothing is
                # authorised (an empty key must not match "Bearer ").
                return False
            expected = f"Bearer {api_key}"
            supplied = self.headers.get("Authorization", "")
            return hmac.compare_digest(expected, supplied)

        def _require_auth(self) -> None:
            if not self._authorised():
                raise SherlockError(
                    "UNAUTHORIZED",
                    "Wymagany poprawny operator Bearer token.",
                    status=401,
                )

        def _body_json(self) -> object:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                raise SherlockError("CONTENT_LENGTH_REQUIRED", "Brak Content-Length.", status=411)
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise SherlockError("INVALID_CONTENT_LENGTH", "Niepoprawny Content-Length.") from exc
            if length < 0 or length > service.settings.max_body_bytes:
                raise SherlockError("BODY_TOO_LARGE", "Request body przekracza limit.", status=413)
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].lower()
            if content_type != "application/json":
                raise SherlockError("JSON_REQUIRED", "Content-Type musi być application/json.", status=415)
            raw = self.rfile.read(length)
            try:
                return json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise SherlockError("INVALID_JSON", "Request body nie jest poprawnym JSON.") from exc

        def _request_target(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query, keep_blank_values=True)
            routed_path = query.get("__osa_path")
            if parsed.path in {"/api/index.py", "/api/index"} and routed_path:
                return "/" + routed_path[0].lstrip("/"), query
            return parsed.path, query

        def _route(self, callback: Callable[[], None]) -> None:
            try:
                callback()
            except SherlockError as exc:
                if exc.status == 401:
                    self.send_response(exc.status)
                    self._security_headers()
                    self.send_header("WWW-Authenticate", 'Bearer realm="sherlock-osa"')
                    body = json.dumps(exc.as_dict(), ensure_ascii=False).encode("utf-8")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self._json(exc.status, exc.as_dict())
            except Exception:
                self._json(
                    500,
                    {"error": {"code": "INTERNAL_ERROR", "message": "Błąd wewnętrzny."}},
                )

        def do_GET(self) -> None:  # noqa: N802
            self._route(self._do_get)

        def _do_get(self) -> None:
            path, query = self._request_target()
            if path in ASSETS:
                filename, content_type = ASSETS[path]
                resource = files("sherlock_osa").joinpath("web", filename)
                self._send_bytes(200, resource.read_bytes(), content_type)
                return
            if path == "/api/v1/health":
                probe = query.get("probe_engine", ["false"])[0].lower() == "true"
                if probe:
                    self._require_auth()
                payload = service.health(probe_engine=probe)
                if isinstance(payload, dict):
                    payload = dict(payload)
                    payload["primary_lookup_engine"] = {
                        "provider": "EmailOSINT",
                        "endpoint_configured": bool(
                            getattr(service.settings, "emailosint_endpoint", "")
                        ),
                        "provider_key_configured": bool(
                            getattr(service.settings, "emailosint_api_key", "")
                        ),
                        "normalizer": "EMAILOSINT_PARITY_PLUS_V1",
                    }
                self._json(200, payload)
                return
            if path == "/api/v1/reference-repos":
                self._json(200, service.reference_repositories())
                return
            if path == "/api/v1/world-atlas":
                self._json(200, atlas_overview())
                return
            if path == "/api/v1/world-atlas/catalog":
                self._json(200, atlas_catalog())
                return

            self._require_auth()
            if path == "/api/v1/agent/capabilities":
                catalog = atlas_catalog()
                self._json(200, build_capability_registry(catalog_tools=catalog["tools"]))
                return
            if path == "/api/v1/capabilities":
                self._json(200, service.capabilities())
                return
            if path == "/api/v1/research/sources":
                sources = getattr(service, "research_sources", None)
                if not callable(sources):
                    raise SherlockError(
                        "RESEARCH_UNAVAILABLE",
                        "Research service nie jest podpięty.",
                        status=503,
                    )
                self._json(200, sources())
                return
            if path == "/api/v1/missions":
                self._json(200, service.list_missions())
                return
            if path == "/api/v1/evidence/verify":
                self._json(200, service.verify_evidence())
                return
            match = MISSION_PATH.fullmatch(path)
            if match:
                self._json(200, service.get_mission(match.group(1)))
                return
            raise SherlockError("NOT_FOUND", "Endpoint nie istnieje.", status=404)

        def do_POST(self) -> None:  # noqa: N802
            self._route(self._do_post)

        def _do_post(self) -> None:
            path, _ = self._request_target()

            if path == "/api/v1/lookup/email":
                # Personal-data trail: operator auth always required,
                # regardless of provider key configuration.
                self._require_auth()
                client = EmailOsintClient.from_settings(service.settings)
                self._json(200, client.lookup(self._body_json()))
                return

            if path == "/api/v1/demo/replay":
                demo_replay = getattr(service, "public_demo_replay", None)
                if not callable(demo_replay):
                    raise SherlockError("NOT_FOUND", "Endpoint nie istnieje.", status=404)
                self._json(200, demo_replay(self._body_json()))
                return

            self._require_auth()

            if path == "/api/v1/search/stream":
                search = getattr(service, "full_search", None)
                if not callable(search):
                    raise SherlockError(
                        "SEARCH_UNAVAILABLE",
                        "Full Search nie jest podpięty.",
                        status=503,
                    )
                body = self._body_json()
                self._start_sse()
                try:
                    result = search(body, event_sink=self._sse)
                    self._sse("case_result", result)
                except SherlockError as exc:
                    self._sse("error", exc.as_dict())
                except Exception:
                    self._sse(
                        "error",
                        {
                            "error": {
                                "code": "INTERNAL_ERROR",
                                "message": "Błąd wewnętrzny Full Search.",
                            }
                        },
                    )
                finally:
                    self.close_connection = True
                return

            if path == "/api/v1/search":
                search = getattr(service, "full_search", None)
                if not callable(search):
                    raise SherlockError(
                        "SEARCH_UNAVAILABLE",
                        "Full Search nie jest podpięty.",
                        status=503,
                    )
                self._json(200, search(self._body_json()))
                return
            if path == "/api/v1/missions":
                self._json(201, service.create_mission(self._body_json()))
                return
            if path == "/api/v1/decisions":
                self._json(200, service.decide(self._body_json()))
                return
            if path == "/api/v1/executions/simulate":
                self._json(201, service.simulate(self._body_json()))
                return
            if path == "/api/v1/research":
                research = getattr(service, "research", None)
                if not callable(research):
                    raise SherlockError(
                        "RESEARCH_UNAVAILABLE",
                        "Research service nie jest podpięty.",
                        status=503,
                    )
                self._json(200, research(self._body_json()))
                return
            if path == "/api/v1/research/stream":
                research = getattr(service, "research", None)
                if not callable(research):
                    raise SherlockError(
                        "RESEARCH_UNAVAILABLE",
                        "Research service nie jest podpięty.",
                        status=503,
                    )
                body = self._body_json()
                self._start_sse()
                try:
                    summary = research(body, event_sink=self._sse)
                    self._sse(
                        "session_summary",
                        {
                            "mission_id": summary.get("mission_id"),
                            "purge": summary.get("purge"),
                            "sources": summary.get("sources"),
                        },
                    )
                except SherlockError as exc:
                    self._sse("error", exc.as_dict())
                except Exception:
                    self._sse(
                        "error",
                        {"error": {"code": "INTERNAL_ERROR", "message": "Błąd wewnętrzny."}},
                    )
                finally:
                    self.close_connection = True
                return
            match = REPLAY_PATH.fullmatch(path)
            if match:
                body = self._body_json()
                if not isinstance(body, dict) or body:
                    raise SherlockError(
                        "EMPTY_OBJECT_REQUIRED",
                        "Replay body musi być pustym obiektem JSON.",
                    )
                self._json(200, service.replay(match.group(1)))
                return
            raise SherlockError("NOT_FOUND", "Endpoint nie istnieje.", status=404)

    return Handler


def create_server(service: MissionService, host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), handler_factory(service))
    server.daemon_threads = True
    return server
